package pq

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

// The fixed test vectors in testdata/vectors.json are shared with the JS
// implementation (libs/js/packages/pq), which must reproduce them byte for
// byte. Regenerate with `go test ./pq -run TestVectors -update` (this mints a
// new certificate, so every field changes).
var update = flag.Bool("update", false, "regenerate testdata/vectors.json")

const vectorsPath = "testdata/vectors.json"

type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }
func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(s)
	*h = v
	return err
}

type vectorRecord struct {
	Direction string   `json:"direction"` // "c2s" or "s2c"
	Counter   uint64   `json:"counter"`
	Type      byte     `json:"type"`
	Data      hexBytes `json:"data"`
	Record    hexBytes `json:"record"`
}

type vectorStream struct {
	Opener  byte           `json:"opener"`
	Index   uint64         `json:"index"`
	KC2S    hexBytes       `json:"k_c2s"`
	KS2C    hexBytes       `json:"k_s2c"`
	Records []vectorRecord `json:"records"`
}

type vector struct {
	// Inputs.
	Transport       byte     `json:"transport"`
	XWingSeed       hexBytes `json:"xwing_seed"`
	CertDER         hexBytes `json:"cert_der"`
	ClientEphSeed   hexBytes `json:"client_eph_seed"`
	ClientEncapSeed hexBytes `json:"client_encap_seed"`
	ServerEncapSeed hexBytes `json:"server_encap_seed"`

	// Outputs.
	Certhash       string         `json:"certhash"`
	IdentityRecord hexBytes       `json:"identity_record"`
	CommitmentCN   string         `json:"commitment_cn"`
	ServerIdentity hexBytes       `json:"server_identity"`
	ClientHello    hexBytes       `json:"client_hello"`
	ServerHello    hexBytes       `json:"server_hello"`
	ClientFinished hexBytes       `json:"client_finished"`
	SessionSecret  hexBytes       `json:"session_secret"`
	Streams        []vectorStream `json:"streams"`
}

type vectorFile struct {
	Comment string   `json:"comment"`
	Vectors []vector `json:"vectors"`
}

func certhashOf(der []byte) string {
	sum := sha256.Sum256(der)
	return "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, sum[:]...))
}

// computeVector fills the outputs of v from its inputs, running both sides of
// the handshake.
func computeVector(t *testing.T, v vector) vector {
	t.Helper()
	_, pub := xwing.DeriveKeyPairPacked(v.XWingSeed)
	v.IdentityRecord = identityRecord(pub)
	v.CommitmentCN = CommitmentCN(v.IdentityRecord)
	v.Certhash = certhashOf(v.CertDER)
	digest, err := certhashDigest(v.Certhash)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCertificate(v.CertDER, v.IdentityRecord, digest); err != nil {
		t.Fatalf("vector certificate: %v", err)
	}

	v.ServerIdentity = encodeServerIdentity(v.CertDER, v.IdentityRecord)
	msg, certDER, record, err := readServerIdentity(bytes.NewReader(v.ServerIdentity))
	if err != nil || !bytes.Equal(msg, v.ServerIdentity) || !bytes.Equal(certDER, v.CertDER) || !bytes.Equal(record, v.IdentityRecord) {
		t.Fatalf("ServerIdentity round trip: %v", err)
	}
	chs, ch, err := newClientHS(v.Transport, v.ServerIdentity, v.IdentityRecord, v.ClientEphSeed, v.ClientEncapSeed)
	if err != nil {
		t.Fatal(err)
	}
	v.ClientHello = ch
	shs, sh, err := serverProcessClientHello(v.Transport, v.ServerIdentity, v.XWingSeed, ch, v.ServerEncapSeed)
	if err != nil {
		t.Fatal(err)
	}
	v.ServerHello = sh
	fin, cSession, err := chs.processServerHello(sh)
	if err != nil {
		t.Fatal(err)
	}
	v.ClientFinished = fin
	sSession, err := shs.processClientFinished(fin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cSession, sSession) {
		t.Fatal("client and server session secrets differ")
	}
	v.SessionSecret = cSession

	v.Streams = nil
	for _, st := range []struct {
		opener byte
		idx    uint64
	}{{openerClient, 0}, {openerServer, 0}, {openerClient, 1}} {
		c2s, s2c := streamKeys(v.SessionSecret, st.opener, st.idx)
		vs := vectorStream{Opener: st.opener, Index: st.idx, KC2S: c2s, KS2C: s2c}
		wc, ws := newRecordCipher(c2s), newRecordCipher(s2c)
		add := func(dir string, rc *recordCipher, typ byte, data []byte) {
			ctr := rc.ctr
			vs.Records = append(vs.Records, vectorRecord{Direction: dir, Counter: ctr, Type: typ, Data: data, Record: rc.seal(nil, typ, data)})
		}
		add("c2s", wc, recData, []byte("hello"))
		add("c2s", wc, recData, nil)
		add("c2s", wc, recEnd, nil)
		add("s2c", ws, recData, []byte("hello back"))
		add("s2c", ws, recEnd, nil)
		v.Streams = append(v.Streams, vs)
	}
	return v
}

func fixedBytes(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestVectors(t *testing.T) {
	if *update {
		seed := fixedBytes(32, 0x00)
		id, err := identityFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		f := vectorFile{Comment: "KPS PQ preview test vectors. Generated by libs/go/pq (go test ./pq -run TestVectors -update). Byte fields are hex. transport: 1 WebRTC, 2 QUIC; opener: 1 client, 2 server; record type: 0 data, 1 end."}
		for _, tr := range []byte{transportWebRTC, transportQUIC} {
			v := vector{
				Transport:       tr,
				XWingSeed:       seed,
				CertDER:         id.certDER,
				ClientEphSeed:   fixedBytes(32, 0x40),
				ClientEncapSeed: fixedBytes(64, 0x80),
				ServerEncapSeed: fixedBytes(64, 0xc0),
			}
			f.Vectors = append(f.Vectors, computeVector(t, v))
		}
		out, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, want := range f.Vectors {
		got := computeVector(t, want)
		gj, _ := json.Marshal(got)
		wj, _ := json.Marshal(want)
		if !bytes.Equal(gj, wj) {
			t.Errorf("transport %d: recomputed vector differs from %s", want.Transport, vectorsPath)
		}
	}
}

func TestExpandLabelLayout(t *testing.T) {
	// info = u16 n || u8 len(L) || L || u8 len(ctx) || ctx, L = "kps pq " || label.
	// Checked against a manual HKDF-Expand with that info.
	secret := fixedBytes(32, 1)
	got := expandLabel(secret, "session", []byte{0xaa, 0xbb}, 32)
	info := append([]byte{0, 32, byte(len("kps pq session"))}, "kps pq session"...)
	info = append(info, 2, 0xaa, 0xbb)
	// HKDF-Expand for n <= 32 is HMAC(secret, info || 0x01).
	want := hmacSHA256(secret, info, []byte{1})
	if !bytes.Equal(got, want) {
		t.Fatalf("expandLabel layout mismatch")
	}
}
