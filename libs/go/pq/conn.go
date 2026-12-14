package pq

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kps "github.com/ethereum/kps/libs/go"
)

// handshakeTimeout bounds the PQ handshake after the transport is up. It
// matches the kps HELLO timeout.
const handshakeTimeout = 15 * time.Second

// ---- server ----

// Options configures Listen.
type Options struct {
	// Identity, when set, is used directly and nothing is written to disk.
	Identity *Identity
	// KeyFile is the persistent identity PEM, created if absent. Ignored when
	// Identity is set. Defaults to "kps-pq.key".
	KeyFile string
}

// Listener accepts kps connections and runs the PQ handshake on each before
// returning it.
type Listener struct {
	inner    *kps.Listener
	id       *Identity
	acceptCh chan kps.Conn
	closed   chan struct{}
	once     sync.Once
}

// Listen binds a kps listener on addr whose certificate commits to the
// identity's X-Wing key. Every accepted connection has completed the PQ
// handshake.
func Listen(ctx context.Context, addr string, opts Options) (*Listener, error) {
	id := opts.Identity
	if id == nil {
		path := opts.KeyFile
		if path == "" {
			path = "kps-pq.key"
		}
		var err error
		if id, err = LoadOrCreateIdentity(path); err != nil {
			return nil, fmt.Errorf("kps pq: load identity: %w", err)
		}
	}
	inner, err := kps.Listen(ctx, addr, kps.Options{Identity: id.KPS})
	if err != nil {
		return nil, err
	}
	l := &Listener{inner: inner, id: id, acceptCh: make(chan kps.Conn, 16), closed: make(chan struct{})}
	go l.loop()
	return l, nil
}

func (l *Listener) loop() {
	for {
		c, err := l.inner.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			pc, err := serverHandshake(c, l.id)
			if err != nil {
				return
			}
			select {
			case l.acceptCh <- pc:
			case <-l.closed:
				_ = pc.Close()
			}
		}()
	}
}

// Accept returns the next connection that completed the PQ handshake.
func (l *Listener) Accept(ctx context.Context) (kps.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Address returns "ip:port:certhash" for ip (see kps.Listener.Address).
func (l *Listener) Address(ip string) string { return l.inner.Address(ip) }
func (l *Listener) Port() int                { return l.inner.Port() }
func (l *Listener) Certhash() string         { return l.inner.Certhash() }
func (l *Listener) Identity() *Identity      { return l.id }

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.inner.Close()
}

func transportByte(c kps.Conn) (byte, error) {
	switch kps.ConnTransport(c) {
	case kps.TransportWebRTC:
		return transportWebRTC, nil
	case kps.TransportQUIC:
		return transportQUIC, nil
	}
	return 0, errors.New("kps pq: unknown transport")
}

// guard closes c with `timeout` if ctx ends before the handshake does. done
// reports whether the handshake finished first.
func guard(ctx context.Context, c kps.Conn) (done func() bool) {
	stop := context.AfterFunc(ctx, func() { _ = c.CloseWithError(kps.CodeTimeout) })
	return stop
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func serverHandshake(c kps.Conn, id *Identity) (_ kps.Conn, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	stop := guard(ctx, c)
	defer func() {
		if !stop() && err == nil {
			err = errors.New("kps pq: handshake timed out")
		}
		if err != nil {
			_ = c.CloseWithError(errorCode(err))
		}
	}()

	tb, err := transportByte(c)
	if err != nil {
		return nil, err
	}
	hs, err := c.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	si := encodeServerIdentity(id.certDER, id.record)
	if _, err := hs.Write(si); err != nil {
		return nil, err
	}
	ch, err := readFixed(hs, msgClientHello, clientHelloSize)
	if err != nil {
		return nil, err
	}
	shs, sh, err := serverProcessClientHello(tb, si, id.seed, ch, randBytes(64))
	if err != nil {
		return nil, err
	}
	if _, err := hs.Write(sh); err != nil {
		return nil, err
	}
	cf, err := readFixed(hs, msgClientFinished, clientFinishedSize)
	if err != nil {
		return nil, err
	}
	session, err := shs.processClientFinished(cf)
	if err != nil {
		return nil, err
	}
	pc := newConn(c, session, openerServer)
	_ = hs.CloseWrite()
	go pc.drainHandshake(hs)
	return pc, nil
}

// ---- client ----

// Dial opens a PQ kps connection over QUIC (see kps.Dial). It returns once
// the PQ handshake has completed.
func Dial(ctx context.Context, addr string) (kps.Conn, error) {
	return dial(ctx, addr, kps.Dial)
}

// DialWebRTC opens a PQ kps connection over WebRTC (see kps.DialWebRTC).
func DialWebRTC(ctx context.Context, addr string) (kps.Conn, error) {
	return dial(ctx, addr, kps.DialWebRTC)
}

func dial(ctx context.Context, addr string, transportDial func(context.Context, string) (kps.Conn, error)) (_ kps.Conn, err error) {
	a, err := kps.ParseAddress(addr)
	if err != nil {
		return nil, err
	}
	digest, err := certhashDigest(a.Certhash)
	if err != nil {
		return nil, err
	}
	c, err := transportDial(ctx, addr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	stop := guard(ctx, c)
	defer func() {
		if !stop() && err == nil {
			err = errors.New("kps pq: handshake timed out")
		}
		if err != nil {
			_ = c.CloseWithError(errorCode(err))
		}
	}()

	tb, err := transportByte(c)
	if err != nil {
		return nil, err
	}
	hs, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	si, certDER, record, err := readServerIdentity(hs)
	if err != nil {
		return nil, err
	}
	if err := checkCertificate(certDER, record, digest); err != nil {
		return nil, err
	}
	chs, ch, err := newClientHS(tb, si, record, randBytes(32), randBytes(64))
	if err != nil {
		return nil, err
	}
	if _, err := hs.Write(ch); err != nil {
		return nil, err
	}
	sh, err := readFixed(hs, msgServerHello, serverHelloSize)
	if err != nil {
		return nil, err
	}
	fin, session, err := chs.processServerHello(sh)
	if err != nil {
		return nil, err
	}
	if _, err := hs.Write(fin); err != nil {
		return nil, err
	}
	pc := newConn(c, session, openerClient)
	_ = hs.CloseWrite()
	go pc.drainHandshake(hs)
	return pc, nil
}

// certhashDigest decodes a certhash ('u' + base64url(0x12 0x20 || digest)).
func certhashDigest(s string) ([]byte, error) {
	if len(s) == 0 || s[0] != 'u' {
		return nil, errors.New("kps pq: certhash missing multibase 'u' prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[1:])
	if err != nil || len(raw) != 34 || raw[0] != 0x12 || raw[1] != 0x20 {
		return nil, errors.New("kps pq: certhash is not a sha2-256 multihash")
	}
	return raw[2:], nil
}

// ---- connection ----

type conn struct {
	inner   kps.Conn
	session []byte
	self    byte // our opener byte

	openMu  sync.Mutex
	nextIdx uint64

	winMu sync.Mutex
	win   replayWindow

	acceptCh chan kps.Stream
}

func newConn(inner kps.Conn, session []byte, self byte) *conn {
	c := &conn{inner: inner, session: session, self: self, acceptCh: make(chan kps.Stream, 64)}
	go c.acceptLoop()
	return c
}

func (c *conn) peer() byte {
	if c.self == openerClient {
		return openerServer
	}
	return openerClient
}

// fail closes the connection with the code err carries.
func (c *conn) fail(err error) { _ = c.inner.CloseWithError(errorCode(err)) }

// drainHandshake reads the handshake stream to its FIN; any further byte is a
// protocol error.
func (c *conn) drainHandshake(hs kps.Stream) {
	var b [1]byte
	n, _ := io.ReadFull(hs, b[:])
	if n > 0 {
		c.fail(protoErr("bytes after the handshake"))
	}
}

func (c *conn) acceptLoop() {
	for {
		s, err := c.inner.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go c.admit(s)
	}
}

// admit reads a peer stream's index, checks it against the replay window and
// surfaces the stream.
func (c *conn) admit(s kps.Stream) {
	var b [8]byte
	if _, err := io.ReadFull(s, b[:]); err != nil {
		// Reset or ended before its index arrived: drop it. Its index, if
		// any, ages out of the window.
		_ = s.CancelRead(kps.CodeProtocolError)
		return
	}
	idx := binary.BigEndian.Uint64(b[:])
	c.winMu.Lock()
	err := c.win.accept(idx)
	c.winMu.Unlock()
	if err != nil {
		c.fail(err)
		return
	}
	ps := newStream(c, s, c.peer(), idx)
	select {
	case c.acceptCh <- ps:
	case <-c.inner.Closed():
		_ = s.Close()
	}
}

func (c *conn) OpenStream(ctx context.Context) (kps.Stream, error) {
	s, err := c.inner.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	c.openMu.Lock()
	idx := c.nextIdx
	c.nextIdx++
	c.openMu.Unlock()
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], idx)
	if _, err := s.Write(b[:]); err != nil {
		_ = s.CloseWithError(kps.CodeInternalError)
		return nil, err
	}
	return newStream(c, s, c.self, idx), nil
}

func (c *conn) AcceptStream(ctx context.Context) (kps.Stream, error) {
	select {
	case s := <-c.acceptCh:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.inner.Closed():
		if err := c.inner.Err(); err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

func (c *conn) Close() error                            { return c.inner.Close() }
func (c *conn) CloseWithError(code kps.ErrorCode) error { return c.inner.CloseWithError(code) }
func (c *conn) Closed() <-chan struct{}                 { return c.inner.Closed() }
func (c *conn) Err() error                              { return c.inner.Err() }
func (c *conn) RemoteAddr() net.Addr                    { return c.inner.RemoteAddr() }

// Datagrams are not part of the preview.
func (c *conn) SendDatagram([]byte) error {
	return &kps.StreamError{Code: kps.CodeUnsupported}
}

func (c *conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.inner.Closed():
		return nil, net.ErrClosed
	}
}

// ---- stream ----

type stream struct {
	c     *conn
	inner kps.Stream

	wmu        sync.Mutex
	w          *recordCipher
	writeEnded atomic.Bool // end record sent, or write half reset

	rmu     sync.Mutex
	r       *recordCipher
	br      *bufio.Reader
	ctBuf   []byte
	pending []byte
	rDone   bool
	rErr    error
}

func newStream(c *conn, inner kps.Stream, opener byte, idx uint64) *stream {
	c2s, s2c := streamKeys(c.session, opener, idx)
	wk, rk := c2s, s2c
	if c.self == openerServer {
		wk, rk = s2c, c2s
	}
	return &stream{
		c:     c,
		inner: inner,
		w:     newRecordCipher(wk),
		r:     newRecordCipher(rk),
		br:    bufio.NewReaderSize(inner, 2*(headerSize+maxRecordCipher)),
		ctBuf: make([]byte, maxRecordCipher),
	}
}

// errRecordLimit is the preview's stand-in for key update.
var errRecordLimit = errors.New("kps pq: stream reached the preview's 2^24-record limit (no key update yet)")

const writeBatchRecords = 4

func (s *stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	n := 0
	buf := make([]byte, 0, writeBatchRecords*(headerSize+maxRecordCipher))
	for len(p) > 0 {
		if s.writeEnded.Load() {
			return n, errors.New("kps pq: write after the write half ended")
		}
		buf = buf[:0]
		batch := 0
		for i := 0; i < writeBatchRecords && len(p) > 0; i++ {
			// Preview limit: keep the last counter value for the end record.
			if s.w.ctr >= maxRecords-1 {
				break
			}
			k := min(len(p), maxRecordData)
			buf = s.w.seal(buf, recData, p[:k])
			p = p[k:]
			batch += k
		}
		if batch == 0 {
			s.writeEnded.Store(true)
			_ = s.inner.ResetWrite(kps.CodeInternalError)
			return n, errRecordLimit
		}
		if _, err := s.inner.Write(buf); err != nil {
			return n, err
		}
		n += batch
	}
	return n, nil
}

func (s *stream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.writeEnded.Swap(true) {
		return nil
	}
	if _, err := s.inner.Write(s.w.seal(nil, recEnd, nil)); err != nil {
		return err
	}
	return s.inner.CloseWrite()
}

func (s *stream) ResetWrite(code kps.ErrorCode) error {
	s.writeEnded.Store(true)
	return s.inner.ResetWrite(code)
}

func (s *stream) CancelRead(code kps.ErrorCode) error { return s.inner.CancelRead(code) }

func (s *stream) Close() error {
	_ = s.CloseWrite()
	return s.inner.Close()
}

func (s *stream) CloseWithError(code kps.ErrorCode) error {
	s.writeEnded.Store(true)
	return s.inner.CloseWithError(code)
}

func (s *stream) Closed() <-chan struct{} { return s.inner.Closed() }
func (s *stream) Err() error              { return s.inner.Err() }

func (s *stream) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.pending) == 0 {
		if s.rDone {
			return 0, s.rErr
		}
		if err := s.readRecord(); err != nil {
			s.rDone, s.rErr = true, err
			return 0, err
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

// readRecord reads and verifies one record into s.pending. It returns io.EOF
// on a verified end record.
func (s *stream) readRecord() error {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(s.br, hdr[:]); err != nil {
		return s.transportReadErr(err)
	}
	n, err := checkHeader(hdr[:])
	if err != nil {
		s.c.fail(err)
		return err
	}
	ct := s.ctBuf[:n]
	if _, err := io.ReadFull(s.br, ct); err != nil {
		return s.transportReadErr(err)
	}
	typ, data, err := s.r.open(hdr[:], ct)
	if err != nil {
		s.c.fail(err)
		return err
	}
	if typ == recEnd {
		go s.checkAfterEnd()
		return io.EOF
	}
	s.pending = data
	return nil
}

// transportReadErr maps an underlying read error: a FIN without a verified
// end record is truncation.
func (s *stream) transportReadErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return &kps.StreamError{Code: kps.CodePQTruncated}
	}
	return err
}

// checkAfterEnd reads on to the FIN after the end record; any byte there is a
// protocol error.
func (s *stream) checkAfterEnd() {
	var b [1]byte
	if n, _ := io.ReadFull(s.br, b[:]); n > 0 {
		s.c.fail(protoErr("bytes after the end record"))
	}
}
