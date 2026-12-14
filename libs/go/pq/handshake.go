package pq

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/cloudflare/circl/kem/xwing"
	"golang.org/x/crypto/hkdf"

	kps "github.com/ethereum/kps/libs/go"
)

// Wire constants (docs/pq-preview.md).
const (
	msgServerIdentity byte = 0x01
	msgClientHello    byte = 0x02
	msgServerHello    byte = 0x03
	msgClientFinished byte = 0x04

	handshakeVersion byte = 1

	algXWing byte = 0x01

	transportWebRTC byte = 0x01
	transportQUIC   byte = 0x02

	confirmSize = 32

	identityRecordSize = 1 + xwing.PublicKeySize
	clientHelloSize    = 2 + xwing.PublicKeySize + xwing.CiphertextSize
	serverHelloSize    = 1 + xwing.CiphertextSize + confirmSize
	clientFinishedSize = 1 + confirmSize

	commitmentCNLen = 43
)

const (
	commitmentDomain = "kps pq identity v1"
	transcriptPrefix = "kps pq v1"
	labelPrefix      = "kps pq "
)

// hsError is a handshake failure, carrying the code the connection is closed
// with.
type hsError struct {
	code kps.ErrorCode
	msg  string
}

func (e *hsError) Error() string { return "kps pq: " + e.msg }

func failHS(format string, args ...any) error {
	return &hsError{code: kps.CodePQHandshakeFailed, msg: fmt.Sprintf(format, args...)}
}

func protoErr(format string, args ...any) error {
	return &hsError{code: kps.CodeProtocolError, msg: fmt.Sprintf(format, args...)}
}

func unsupportedErr(format string, args ...any) error {
	return &hsError{code: kps.CodeUnsupported, msg: fmt.Sprintf(format, args...)}
}

// errorCode maps an error from this package to the code the connection is
// closed with.
func errorCode(err error) kps.ErrorCode {
	var he *hsError
	if errors.As(err, &he) {
		return he.code
	}
	return kps.CodePQHandshakeFailed
}

// identityRecord is alg_id || public_key.
func identityRecord(xwingPub []byte) []byte {
	return append([]byte{algXWing}, xwingPub...)
}

// CommitmentCN is base64url-nopad(SHA-256("kps pq identity v1" || record)),
// the certificate CN that pins an identity record.
func CommitmentCN(record []byte) string {
	h := sha256.New()
	h.Write([]byte(commitmentDomain))
	h.Write(record)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// expandLabel is HKDF-Expand-SHA-256(secret, u16 n || u8 len(L) || L ||
// u8 len(ctx) || ctx, n) with L = "kps pq " || label.
func expandLabel(secret []byte, label string, ctx []byte, n int) []byte {
	l := labelPrefix + label
	info := make([]byte, 0, 4+len(l)+len(ctx))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(l)))
	info = append(info, l...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), out); err != nil {
		panic(err)
	}
	return out
}

func hmacSHA256(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// masterSecret = Extract(salt = Extract(0^32, ss_s), ikm = ss_e).
func masterSecret(ssS, ssE []byte) []byte {
	static := hkdf.Extract(sha256.New, ssS, make([]byte, 32))
	return hkdf.Extract(sha256.New, ssE, static)
}

func confirmS(master, tClientHello, ctE []byte) []byte {
	return hmacSHA256(expandLabel(master, "s confirm", nil, 32), tClientHello, ctE)
}

func confirmC(master, tServerHello []byte) []byte {
	return hmacSHA256(expandLabel(master, "c confirm", nil, 32), tServerHello)
}

func sessionSecret(master, tServerHello []byte) []byte {
	return expandLabel(master, "session", tServerHello, 32)
}

// transcript is the running hash T(i) = SHA-256(prefix || msg_1 || ... || msg_i).
type transcript struct{ h hash.Hash }

func newTranscript(transport byte) *transcript {
	t := &transcript{h: sha256.New()}
	t.h.Write([]byte(transcriptPrefix))
	t.h.Write([]byte{transport})
	return t
}

func (t *transcript) add(msg []byte) { t.h.Write(msg) }
func (t *transcript) sum() []byte    { return t.h.Sum(nil) }

// ---- messages ----

func encodeServerIdentity(certDER, record []byte) []byte {
	out := make([]byte, 0, 4+len(certDER)+len(record))
	out = append(out, msgServerIdentity, handshakeVersion)
	out = binary.BigEndian.AppendUint16(out, uint16(len(certDER)))
	out = append(out, certDER...)
	return append(out, record...)
}

// readServerIdentity reads one ServerIdentity off r and returns the whole
// message plus its cert_der and identity_record fields.
func readServerIdentity(r io.Reader) (msg, certDER, record []byte, err error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:2]); err != nil {
		return nil, nil, nil, readErr(err)
	}
	if head[0] != msgServerIdentity {
		return nil, nil, nil, protoErr("expected ServerIdentity, got message type %#x", head[0])
	}
	if head[1] != handshakeVersion {
		return nil, nil, nil, unsupportedErr("handshake version %d", head[1])
	}
	if _, err := io.ReadFull(r, head[2:4]); err != nil {
		return nil, nil, nil, readErr(err)
	}
	certLen := int(binary.BigEndian.Uint16(head[2:4]))
	body := make([]byte, certLen+1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, nil, nil, readErr(err)
	}
	if body[certLen] != algXWing {
		return nil, nil, nil, failHS("unknown identity algorithm %#x", body[certLen])
	}
	pub := make([]byte, xwing.PublicKeySize)
	if _, err := io.ReadFull(r, pub); err != nil {
		return nil, nil, nil, readErr(err)
	}
	msg = make([]byte, 0, 4+len(body)+len(pub))
	msg = append(append(append(msg, head[:]...), body...), pub...)
	return msg, msg[4 : 4+certLen], msg[4+certLen:], nil
}

// readFixed reads a fixed-length message of type typ.
func readFixed(r io.Reader, typ byte, size int) ([]byte, error) {
	msg := make([]byte, size)
	if _, err := io.ReadFull(r, msg[:1]); err != nil {
		return nil, readErr(err)
	}
	if msg[0] != typ {
		return nil, protoErr("expected message type %#x, got %#x", typ, msg[0])
	}
	if typ == msgClientHello {
		if _, err := io.ReadFull(r, msg[1:2]); err != nil {
			return nil, readErr(err)
		}
		if msg[1] != handshakeVersion {
			return nil, unsupportedErr("handshake version %d", msg[1])
		}
		if _, err := io.ReadFull(r, msg[2:]); err != nil {
			return nil, readErr(err)
		}
		return msg, nil
	}
	if _, err := io.ReadFull(r, msg[1:]); err != nil {
		return nil, readErr(err)
	}
	return msg, nil
}

func readErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return protoErr("handshake stream ended early")
	}
	return err
}

// ---- certificate rules ----

var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}

// checkCertificate applies the client's pinning rules to a ServerIdentity:
// SHA-256(cert_der) is the pinned digest, the Subject and Issuer are exactly
// one RDN with one CN, and that CN is the commitment to record.
func checkCertificate(certDER, record, pinnedDigest []byte) error {
	sum := sha256.Sum256(certDER)
	if subtle.ConstantTimeCompare(sum[:], pinnedDigest) != 1 {
		return failHS("certificate does not match the certhash")
	}
	cn, err := certCommitmentCN(certDER)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(cn), []byte(CommitmentCN(record))) != 1 {
		return failHS("certificate CN is not the commitment to the identity record")
	}
	return nil
}

// certCommitmentCN returns the CN of a certificate whose Subject and Issuer are
// both exactly one RDN with one CommonName of 43 base64url characters.
func certCommitmentCN(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", failHS("malformed certificate: %v", err)
	}
	if string(cert.RawIssuer) != string(cert.RawSubject) {
		return "", failHS("certificate Issuer differs from Subject")
	}
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(cert.RawSubject, &rdns); err != nil || len(rest) != 0 {
		return "", failHS("malformed certificate Subject")
	}
	if len(rdns) != 1 || len(rdns[0]) != 1 || !rdns[0][0].Type.Equal(oidCommonName) {
		return "", failHS("certificate Subject is not exactly one CommonName")
	}
	cn, ok := rdns[0][0].Value.(string)
	if !ok || len(cn) != commitmentCNLen {
		return "", failHS("certificate CN is not a %d-character commitment", commitmentCNLen)
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(cn); err != nil {
		return "", failHS("certificate CN is not base64url")
	}
	return cn, nil
}

// ---- client side ----

type clientHS struct {
	tr     *transcript
	esk    []byte
	ssS    []byte
	master []byte
}

// newClientHS processes a verified ServerIdentity and builds ClientHello.
// ephSeed (32 bytes) derives the ephemeral key pair; encapSeed (64 bytes) is
// the randomness for the encapsulation to the static key.
func newClientHS(transport byte, serverIdentity, record, ephSeed, encapSeed []byte) (*clientHS, []byte, error) {
	pkS := record[1:]
	ssS, ctS, err := xwing.Encapsulate(pkS, encapSeed)
	if err != nil {
		return nil, nil, failHS("server static key: %v", err)
	}
	esk, epk := xwing.DeriveKeyPairPacked(ephSeed)
	hello := make([]byte, 0, clientHelloSize)
	hello = append(hello, msgClientHello, handshakeVersion)
	hello = append(hello, epk...)
	hello = append(hello, ctS...)

	tr := newTranscript(transport)
	tr.add(serverIdentity)
	tr.add(hello)
	return &clientHS{tr: tr, esk: esk, ssS: ssS}, hello, nil
}

// processServerHello checks ServerHello and returns ClientFinished and the
// session secret.
func (c *clientHS) processServerHello(sh []byte) (finished, session []byte, err error) {
	ctE := sh[1 : 1+xwing.CiphertextSize]
	gotConfirm := sh[1+xwing.CiphertextSize:]
	tCH := c.tr.sum()
	ssE := xwing.Decapsulate(ctE, c.esk)
	master := masterSecret(c.ssS, ssE)
	if !hmac.Equal(gotConfirm, confirmS(master, tCH, ctE)) {
		return nil, nil, failHS("server confirmation failed")
	}
	c.tr.add(sh)
	tSH := c.tr.sum()
	finished = append([]byte{msgClientFinished}, confirmC(master, tSH)...)
	return finished, sessionSecret(master, tSH), nil
}

// ---- server side ----

type serverHS struct {
	tr       *transcript
	session  []byte
	confirmC []byte
}

// serverProcessClientHello checks ClientHello against the static key and
// builds ServerHello. encapSeed (64 bytes) is the randomness for the
// encapsulation to the client's ephemeral key.
func serverProcessClientHello(transport byte, serverIdentity, staticSeed, ch, encapSeed []byte) (*serverHS, []byte, error) {
	epk := ch[2 : 2+xwing.PublicKeySize]
	ctS := ch[2+xwing.PublicKeySize:]
	// Encapsulate unpacks epk, which runs the ML-KEM encapsulation key check
	// (FIPS 203 §7.2).
	ssE, ctE, err := xwing.Encapsulate(epk, encapSeed)
	if err != nil {
		return nil, nil, failHS("client ephemeral key: %v", err)
	}
	ssS := xwing.Decapsulate(ctS, staticSeed)

	tr := newTranscript(transport)
	tr.add(serverIdentity)
	tr.add(ch)
	tCH := tr.sum()
	master := masterSecret(ssS, ssE)

	sh := make([]byte, 0, serverHelloSize)
	sh = append(sh, msgServerHello)
	sh = append(sh, ctE...)
	sh = append(sh, confirmS(master, tCH, ctE)...)
	tr.add(sh)
	tSH := tr.sum()
	return &serverHS{tr: tr, session: sessionSecret(master, tSH), confirmC: confirmC(master, tSH)}, sh, nil
}

func (s *serverHS) processClientFinished(cf []byte) ([]byte, error) {
	if !hmac.Equal(cf[1:], s.confirmC) {
		return nil, failHS("client confirmation failed")
	}
	return s.session, nil
}
