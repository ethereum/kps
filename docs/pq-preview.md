# Post-quantum preview (wire format as implemented)

> **Preview.** This describes what the `pq` branch implements today
> (`libs/go/pq`, `libs/js/packages/pq`). It is not part of SPEC.md, the wire
> format will change, and there is no compatibility with v1 peers or with
> later versions of this format.

The preview adds a security layer on top of the ordinary KPS connection API,
on both transports. It authenticates the server and agrees session keys with
**X-Wing** (X25519 + ML-KEM-768), then encrypts every stream with
**AES-256-GCM**. Breaking a connection needs a break of the outer DTLS/TLS
*and* of both X25519 and ML-KEM.

Every connection runs it; a client refuses a server that doesn't, and the
other way round.

## Identity

The server holds a static X-Wing key from its own random 32-byte seed (never
derived from the ECDSA key).

```
identity_record = 0x01 || xwing_public_key          (1 + 1216 bytes)
commitment      = SHA-256("kps pq identity v1" || identity_record)
CN              = base64url-nopad(commitment)       (43 characters)
```

The certificate's Subject and Issuer are exactly one RDN holding exactly one
CommonName, that CN. Everything else is the usual KPS certificate, so the
address format (`<ip>:<port>:<certhash>`) is unchanged: the certhash pins the
certificate, and the certificate pins the X-Wing key.

## Handshake

Right after the transport connection is up, the server opens one ordinary
stream (its first) and the handshake runs on it. Neither side opens other
streams until the handshake is done. Messages are self-delimiting:

```
ServerIdentity = 0x01 || u8 version=1 || u16 cert_len || cert_der || identity_record
ClientHello    = 0x02 || u8 version=1 || epk (1216) || ct_s (1120)
ServerHello    = 0x03 || ct_e (1120) || confirm_s (32)
ClientFinished = 0x04 || confirm_c (32)
```

1. **ServerIdentity (S→C).** The client checks `SHA-256(cert_der)` against the
   certhash, the Subject/Issuer rule above, and that the CN is the commitment
   to `identity_record`. The copy in this message is used everywhere, so
   nothing depends on a browser exposing the remote certificate.
2. **ClientHello (C→S).** An ephemeral X-Wing key `epk`, and
   `(ct_s, ss_s) = Encap(static key)`.
3. **ServerHello (S→C).** `ss_s = Decap(ct_s)`, `(ct_e, ss_e) = Encap(epk)`.
4. **ClientFinished (C→S).** The client checks `confirm_s` and answers with
   `confirm_c`. Both sides then send FIN on the handshake stream.

Both public keys get the FIPS 203 §7.2 encapsulation key check. Key schedule
(HKDF/HMAC with SHA-256):

```
ExpandLabel(secret, label, ctx, n) =
    HKDF-Expand(secret, u16 n || u8 len(L) || L || u8 len(ctx) || ctx, n),  L = "kps pq " || label
T(i)           = SHA-256("kps pq v1" || transport || msg_1 || ... || msg_i)   # 0x01 WebRTC, 0x02 QUIC
master_secret  = HKDF-Extract(salt = HKDF-Extract(0^32, ss_s), ikm = ss_e)
confirm_s      = HMAC(ExpandLabel(master_secret, "s confirm", "", 32), T(ClientHello) || ct_e)
confirm_c      = HMAC(ExpandLabel(master_secret, "c confirm", "", 32), T(ServerHello))
session_secret = ExpandLabel(master_secret, "session", T(ServerHello), 32)
```

Any failed check closes the connection with `pq-handshake-failed` (12).

## Streams

Each side numbers the streams it opens from 0 and sends the number as the
stream's first 8 bytes (u64). The acceptor keeps, per opener, a 65,536-wide
sliding window and rejects a reused or too-old index (`protocol-error`).

```
ctx   = opener (0x01 client, 0x02 server) || u64 stream_index
k_c2s = ExpandLabel(session_secret, "stream c2s", ctx, 32)
k_s2c = ExpandLabel(session_secret, "stream s2c", ctx, 32)

record    = u16 header || AES-256-GCM ciphertext   # header = ciphertext length, 17..16401; also the AAD
plaintext = type (0x00 data, 0x01 end) || data (0..16384 bytes)
nonce     = 96-bit big-endian record counter, per direction per stream
```

A reader reports EOF only on a verified `end` record. A FIN without one is a
stream error `pq-truncated` (13); bytes after `end` are a `protocol-error`; a
record that fails authentication is `pq-handshake-failed`. Resets and
cancellations travel outside the records, so an attacker who breaks the
outer layer can still drop or reset streams (denial of service), but can't
read, alter, replay or silently truncate them.

## Preview limits

- No key update: a writer stops a stream with `internal-error` at 2^24 records
  (about 256 GiB).
- No datagrams: `SendDatagram` fails with `unsupported`.
- Go (server and client) and the browser WebRTC client only. Rust and the Node
  QUIC packages don't speak it.

Test vectors: `libs/go/pq/testdata/vectors.json`; the JS tests reproduce them
byte for byte.
