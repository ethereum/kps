package pq

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
)

// Record layer (docs/pq-preview.md): record = u16 header || AES-256-GCM
// ciphertext. The header is the ciphertext length and is the AAD; the
// plaintext is a type byte then data; the nonce is a 96-bit big-endian record
// counter, per direction per stream.
const (
	recData byte = 0x00
	recEnd  byte = 0x01

	maxRecordData   = 16384
	tagSize         = 16
	minRecordCipher = 1 + tagSize
	maxRecordCipher = 1 + maxRecordData + tagSize // 16,401
	headerSize      = 2

	// Preview limit: no key update. A writer stops at 2^24 records on one
	// stream (see stream.Write).
	maxRecords = 1 << 24
)

const (
	openerClient byte = 0x01
	openerServer byte = 0x02
)

// streamKeys returns k_c2s and k_s2c for the stream opened by opener with
// index idx: ExpandLabel(session_secret, "stream c2s"/"stream s2c",
// opener || u64 idx, 32).
func streamKeys(session []byte, opener byte, idx uint64) (c2s, s2c []byte) {
	ctx := make([]byte, 9)
	ctx[0] = opener
	binary.BigEndian.PutUint64(ctx[1:], idx)
	return expandLabel(session, "stream c2s", ctx, 32), expandLabel(session, "stream s2c", ctx, 32)
}

// recordCipher seals or opens the records of one direction of one stream.
type recordCipher struct {
	aead cipher.AEAD
	ctr  uint64
}

func newRecordCipher(key []byte) *recordCipher {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return &recordCipher{aead: aead}
}

func (c *recordCipher) nonce() []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], c.ctr)
	return n
}

// seal appends one record carrying typ || data to dst.
func (c *recordCipher) seal(dst []byte, typ byte, data []byte) []byte {
	ctLen := 1 + len(data) + tagSize
	start := len(dst)
	dst = binary.BigEndian.AppendUint16(dst, uint16(ctLen))
	header := dst[start : start+headerSize]
	pt := make([]byte, 0, 1+len(data))
	pt = append(append(pt, typ), data...)
	dst = c.aead.Seal(dst, c.nonce(), pt, header)
	c.ctr++
	return dst
}

// checkHeader validates a record header and returns the ciphertext length.
func checkHeader(h []byte) (int, error) {
	v := binary.BigEndian.Uint16(h)
	if v&0x8000 != 0 {
		return 0, protoErr("record header reserved bit set")
	}
	n := int(v)
	if n < minRecordCipher || n > maxRecordCipher {
		return 0, protoErr("record length %d out of range", n)
	}
	return n, nil
}

// open verifies one record and returns its type and data.
func (c *recordCipher) open(header, ct []byte) (byte, []byte, error) {
	pt, err := c.aead.Open(ct[:0], c.nonce(), ct, header)
	if err != nil {
		return 0, nil, failHS("record authentication failed")
	}
	c.ctr++
	if pt[0] != recData && pt[0] != recEnd {
		return 0, nil, protoErr("unknown record type %#x", pt[0])
	}
	if pt[0] == recEnd && len(pt) != 1 {
		return 0, nil, protoErr("end record carries data")
	}
	return pt[0], pt[1:], nil
}

// replayWindow tracks the stream indexes accepted from one opener: it rejects
// an index already accepted and any index at or below highest − W.
type replayWindow struct {
	seen    bool
	highest uint64
	bits    [windowSize / 64]uint64
}

const windowSize = 65536

func (w *replayWindow) bit(i uint64) (word int, mask uint64) {
	j := i % windowSize
	return int(j / 64), 1 << (j % 64)
}

// accept records idx, or returns an error if it is a replay or too old.
func (w *replayWindow) accept(idx uint64) error {
	switch {
	case !w.seen:
		w.seen = true
		w.highest = idx
	case idx > w.highest:
		if idx-w.highest >= windowSize {
			w.bits = [windowSize / 64]uint64{}
		} else {
			for i := w.highest + 1; i < idx; i++ {
				word, mask := w.bit(i)
				w.bits[word] &^= mask
			}
		}
		w.highest = idx
		word, mask := w.bit(idx)
		w.bits[word] &^= mask
	case w.highest-idx >= windowSize:
		return protoErr("stream index %d is below the replay window", idx)
	}
	word, mask := w.bit(idx)
	if w.bits[word]&mask != 0 {
		return protoErr("stream index %d reused", idx)
	}
	w.bits[word] |= mask
	return nil
}
