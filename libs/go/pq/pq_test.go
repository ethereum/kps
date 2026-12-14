package pq

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	kps "github.com/ethereum/kps/libs/go"
)

type dialFunc func(context.Context, string) (kps.Conn, error)

var transports = []struct {
	name string
	dial dialFunc
	raw  dialFunc
}{
	{"quic", Dial, kps.Dial},
	{"webrtc", DialWebRTC, kps.DialWebRTC},
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func newTestListener(t *testing.T) *Listener {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	l, err := Listen(context.Background(), "127.0.0.1:0", Options{Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// echoServer echoes every stream of every accepted connection.
func echoServer(t *testing.T, l *Listener) {
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := c.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						_, _ = io.Copy(s, s)
						_ = s.CloseWrite()
					}()
				}
			}()
		}
	}()
}

func roundTrip(t *testing.T, c kps.Conn, payload []byte) {
	t.Helper()
	s, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {
		if _, err := s.Write(payload); err != nil {
			errc <- err
			return
		}
		errc <- s.CloseWrite()
	}()
	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestEchoAndLargeStream(t *testing.T) {
	l := newTestListener(t)
	echoServer(t, l)
	big := make([]byte, 4<<20+12345)
	_, _ = rand.Read(big)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			c, err := tr.dial(testCtx(t), l.Address("127.0.0.1"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			roundTrip(t, c, []byte("hello, post-quantum world"))
			roundTrip(t, c, nil) // end record only
			roundTrip(t, c, big)

			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					roundTrip(t, c, bytes.Repeat([]byte{byte(i)}, 100_000+i))
				}(i)
			}
			wg.Wait()
		})
	}
}

func TestServerOpensStream(t *testing.T) {
	l := newTestListener(t)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				c, err := l.Accept(testCtx(t))
				if err != nil {
					done <- err
					return
				}
				s, err := c.OpenStream(testCtx(t))
				if err != nil {
					done <- err
					return
				}
				_, err = s.Write([]byte("from server"))
				if err == nil {
					err = s.CloseWrite()
				}
				done <- err
			}()
			c, err := tr.dial(testCtx(t), l.Address("127.0.0.1"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			s, err := c.AcceptStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(s)
			if err != nil || string(got) != "from server" {
				t.Fatalf("got %q, %v", got, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIdentityPEMRoundTrip(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p, err := id.PEM()
	if err != nil {
		t.Fatal(err)
	}
	back, err := IdentityFromPEM(p)
	if err != nil {
		t.Fatal(err)
	}
	if back.Certhash() != id.Certhash() || !bytes.Equal(back.Record(), id.Record()) {
		t.Fatal("PEM round trip changed the identity")
	}
	// The PEM still loads as a plain kps identity with the same certhash.
	plain, err := kps.IdentityFromPEM(p)
	if err != nil || plain.Certhash != id.Certhash() {
		t.Fatalf("plain load: %v", err)
	}
	// A seed that the certificate doesn't commit to is refused.
	other := strings.Replace(p, p[strings.Index(p, "-----BEGIN KPS PQ XWING SEED"):], "", 1)
	other2, _ := GenerateIdentity()
	o2pem, _ := other2.PEM()
	other += o2pem[strings.Index(o2pem, "-----BEGIN KPS PQ XWING SEED"):]
	if _, err := IdentityFromPEM(other); err == nil {
		t.Fatal("mismatched seed accepted")
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	mustOK := func(i uint64) {
		t.Helper()
		if err := w.accept(i); err != nil {
			t.Fatalf("accept %d: %v", i, err)
		}
	}
	mustErr := func(i uint64) {
		t.Helper()
		if err := w.accept(i); err == nil {
			t.Fatalf("accept %d: want error", i)
		}
	}
	mustOK(0)
	mustErr(0)
	mustOK(2)
	mustOK(1) // out of order within the window
	mustErr(1)
	mustOK(windowSize + 1) // window now (1, windowSize+1]
	mustErr(1)             // below the window
	mustOK(3)              // gap still inside the window
	mustErr(3)
	mustOK(3 * windowSize) // jump clears everything
	mustErr(2 * windowSize)
	mustOK(2*windowSize + 1)
}

// ---- negative tests ----

// closeCode waits for c to close and returns its error code (QUIC only;
// WebRTC carries no close reason).
func closeCode(t *testing.T, c kps.Conn) kps.ErrorCode {
	t.Helper()
	select {
	case <-c.Closed():
	case <-time.After(20 * time.Second):
		t.Fatal("connection did not close")
	}
	var se *kps.StreamError
	if errors.As(c.Err(), &se) {
		return se.Code
	}
	return kps.CodeNone
}

func wantHSCode(t *testing.T, err error, code kps.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	var he *hsError
	if !errors.As(err, &he) || he.code != code {
		t.Fatalf("error %v: want a handshake error with code %d", err, code)
	}
}

// rogueServer listens with a plain kps identity and runs fn on each accepted
// connection instead of the real handshake.
func rogueServer(t *testing.T, id *kps.Identity, fn func(c kps.Conn)) string {
	t.Helper()
	l, err := kps.Listen(context.Background(), "127.0.0.1:0", kps.Options{Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go fn(c)
		}
	}()
	return l.Address("127.0.0.1")
}

// sendServerIdentity opens the handshake stream and sends a ServerIdentity.
func sendServerIdentity(c kps.Conn, certDER, record []byte) {
	hs, err := c.OpenStream(context.Background())
	if err != nil {
		return
	}
	_, _ = hs.Write(encodeServerIdentity(certDER, record))
	_, _ = io.Copy(io.Discard, hs)
}

func TestClientRejectsWrongCertificate(t *testing.T) {
	real, _ := GenerateIdentity()
	other, _ := GenerateIdentity()
	v1, _ := kps.GenerateIdentity() // empty Subject
	v1DER, _ := certDERFromIdentity(v1)

	cases := []struct {
		name    string
		id      *kps.Identity
		certDER []byte
		record  []byte
	}{
		// ServerIdentity carries another PQ identity's (self-consistent)
		// certificate: it doesn't hash to the certhash.
		{"wrong certhash", real.KPS, other.certDER, other.record},
		// The certificate is right but the record isn't the one it commits to.
		{"CN mismatch", real.KPS, real.certDER, other.record},
		// A v1 certificate (empty Subject).
		{"v1 certificate", v1, v1DER, real.record},
	}
	for _, tc := range cases {
		for _, tr := range transports {
			t.Run(tc.name+"/"+tr.name, func(t *testing.T) {
				addr := rogueServer(t, tc.id, func(c kps.Conn) { sendServerIdentity(c, tc.certDER, tc.record) })
				_, err := tr.dial(testCtx(t), addr)
				wantHSCode(t, err, kps.CodePQHandshakeFailed)
			})
		}
	}
}

func TestClientRejectsTamperedConfirmS(t *testing.T) {
	id, _ := GenerateIdentity()
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			addr := rogueServer(t, id.KPS, func(c kps.Conn) {
				tb, _ := transportByte(c)
				hs, err := c.OpenStream(context.Background())
				if err != nil {
					return
				}
				si := encodeServerIdentity(id.certDER, id.record)
				_, _ = hs.Write(si)
				ch, err := readFixed(hs, msgClientHello, clientHelloSize)
				if err != nil {
					return
				}
				_, sh, err := serverProcessClientHello(tb, si, id.seed, ch, randBytes(64))
				if err != nil {
					return
				}
				sh[len(sh)-1] ^= 1
				_, _ = hs.Write(sh)
				_, _ = io.Copy(io.Discard, hs)
			})
			_, err := tr.dial(testCtx(t), addr)
			wantHSCode(t, err, kps.CodePQHandshakeFailed)
		})
	}
}

func TestServerRejectsTamperedConfirmC(t *testing.T) {
	l := newTestListener(t)
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			if _, err := l.Accept(context.Background()); err != nil {
				return
			}
			accepted <- struct{}{}
		}
	}()
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			c, err := tr.raw(testCtx(t), l.Address("127.0.0.1"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			tb, _ := transportByte(c)
			hs, err := c.AcceptStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			si, _, record, err := readServerIdentity(hs)
			if err != nil {
				t.Fatal(err)
			}
			chs, ch, err := newClientHS(tb, si, record, randBytes(32), randBytes(64))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = hs.Write(ch)
			sh, err := readFixed(hs, msgServerHello, serverHelloSize)
			if err != nil {
				t.Fatal(err)
			}
			fin, _, err := chs.processServerHello(sh)
			if err != nil {
				t.Fatal(err)
			}
			fin[len(fin)-1] ^= 1
			_, _ = hs.Write(fin)
			code := closeCode(t, c)
			if tr.name == "quic" && code != kps.CodePQHandshakeFailed {
				t.Fatalf("close code %d, want %d", code, kps.CodePQHandshakeFailed)
			}
			select {
			case <-accepted:
				t.Fatal("server accepted a connection with a bad ClientFinished")
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}

// pqConnPair dials l and returns both ends.
func pqConnPair(t *testing.T, l *Listener, dial dialFunc) (client, server *conn) {
	t.Helper()
	sc := make(chan kps.Conn, 1)
	go func() {
		c, err := l.Accept(testCtx(t))
		if err == nil {
			sc <- c
		}
	}()
	c, err := dial(testCtx(t), l.Address("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	select {
	case s := <-sc:
		return c.(*conn), s.(*conn)
	case <-time.After(20 * time.Second):
		t.Fatal("server did not accept")
	}
	return nil, nil
}

// rawStreamWithIndex opens an underlying stream and sends idx as its index.
func rawStreamWithIndex(t *testing.T, c *conn, idx uint64) kps.Stream {
	t.Helper()
	s, err := c.inner.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], idx)
	if _, err := s.Write(b[:]); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReplayedStreamIndex(t *testing.T) {
	l := newTestListener(t)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			client, server := pqConnPair(t, l, tr.dial)
			// A real stream takes index 0, then a raw stream reuses it.
			s, err := client.OpenStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = s.Write([]byte("x"))
			if _, err := server.AcceptStream(testCtx(t)); err != nil {
				t.Fatal(err)
			}
			_ = rawStreamWithIndex(t, client, 0)
			code := closeCode(t, server.inner)
			if tr.name == "quic" && code != kps.CodeProtocolError {
				t.Fatalf("close code %d, want protocol-error", code)
			}
		})
	}
}

func TestTruncatedStream(t *testing.T) {
	l := newTestListener(t)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			client, server := pqConnPair(t, l, tr.dial)
			cs, err := client.OpenStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cs.Write([]byte("partial")); err != nil {
				t.Fatal(err)
			}
			// FIN without an end record.
			_ = cs.(*stream).inner.CloseWrite()
			ss, err := server.AcceptStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(ss)
			var se *kps.StreamError
			if !errors.As(err, &se) || se.Code != kps.CodePQTruncated {
				t.Fatalf("read err %v, want pq-truncated", err)
			}
			if string(got) != "partial" {
				t.Fatalf("got %q before the truncation", got)
			}
		})
	}
}

func TestFlippedRecordByte(t *testing.T) {
	l := newTestListener(t)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			client, server := pqConnPair(t, l, tr.dial)
			raw := rawStreamWithIndex(t, client, 0)
			c2s, _ := streamKeys(client.session, openerClient, 0)
			rec := newRecordCipher(c2s).seal(nil, recData, []byte("tamper me"))
			rec[5] ^= 0x40
			_, _ = raw.Write(rec)
			ss, err := server.AcceptStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(ss); err == nil {
				t.Fatal("tampered record read without error")
			}
			code := closeCode(t, server.inner)
			if tr.name == "quic" && code != kps.CodePQHandshakeFailed {
				t.Fatalf("close code %d, want pq-handshake-failed", code)
			}
		})
	}
}

func TestBytesAfterEnd(t *testing.T) {
	l := newTestListener(t)
	client, server := pqConnPair(t, l, Dial)
	raw := rawStreamWithIndex(t, client, 0)
	c2s, _ := streamKeys(client.session, openerClient, 0)
	rc := newRecordCipher(c2s)
	buf := rc.seal(nil, recData, []byte("ok"))
	buf = rc.seal(buf, recEnd, nil)
	buf = append(buf, 0xff)
	_, _ = raw.Write(buf)
	_ = raw.CloseWrite()
	ss, err := server.AcceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(ss)
	if err != nil || string(got) != "ok" {
		t.Fatalf("got %q, %v", got, err)
	}
	if code := closeCode(t, server.inner); code != kps.CodeProtocolError {
		t.Fatalf("close code %d, want protocol-error", code)
	}
}

func TestDatagramsUnsupported(t *testing.T) {
	l := newTestListener(t)
	client, _ := pqConnPair(t, l, Dial)
	var se *kps.StreamError
	if err := client.SendDatagram([]byte("x")); !errors.As(err, &se) || se.Code != kps.CodeUnsupported {
		t.Fatalf("SendDatagram: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := client.ReceiveDatagram(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReceiveDatagram: %v", err)
	}
}

func TestRecordLimit(t *testing.T) {
	l := newTestListener(t)
	client, _ := pqConnPair(t, l, Dial)
	s, err := client.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	ps := s.(*stream)
	ps.w.ctr = maxRecords - 2 // room for one more data record, then end
	if _, err := ps.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Write([]byte("b")); !errors.Is(err, errRecordLimit) {
		t.Fatalf("Write past the limit: %v", err)
	}
}
