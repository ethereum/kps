// The PQ preview layer as a wrapper over a core Connection: runs the client
// handshake on the first server-opened stream, then encrypts every stream.

import { parseAddress, decodeCerthash, streamError, reasonFrom } from '@kpstreams/core'
import type {
  Connection, Stream, DialOptions, OpenStreamOptions, AcceptStreamOptions,
  ConnCloseInfo, StreamCloseInfo, KpsReason,
} from '@kpstreams/core'
import { dial as dialWebRTC } from '@kpstreams/webrtc-client'
import {
  ClientHandshake, checkCertificate, PqError, failHS, protoErr, concat,
  MSG_SERVER_IDENTITY, MSG_SERVER_HELLO, HANDSHAKE_VERSION, ALG_XWING, XWING_PK,
  SERVER_HELLO_SIZE, TRANSPORT_WEBRTC,
} from './handshake.js'
import {
  RecordCipher, ReplayWindow, streamKeys, checkHeader,
  REC_DATA, REC_END, MAX_RECORD_DATA, HEADER, MAX_RECORDS, OPENER_CLIENT, OPENER_SERVER,
} from './record.js'

const DEFAULT_TIMEOUT = 15_000

function reasonOf(e: unknown): KpsReason {
  if (e instanceof PqError) return { code: e.code, message: e.message }
  return { code: 'pq-handshake-failed', message: (e as Error)?.message }
}

/** Reads exact byte counts from a ReadableStream. */
class ByteReader {
  #r: ReadableStreamDefaultReader<Uint8Array>
  #chunks: Uint8Array[] = []
  #len = 0

  constructor(r: ReadableStreamDefaultReader<Uint8Array>) { this.#r = r }

  /** n bytes, or null at EOF (`partial` tells whether some bytes were read). */
  async read(n: number): Promise<Uint8Array | { eof: true; partial: boolean }> {
    while (this.#len < n) {
      const { value, done } = await this.#r.read()
      if (done) return { eof: true, partial: this.#len > 0 }
      if (value.length) { this.#chunks.push(value); this.#len += value.length }
    }
    const all = this.#chunks.length === 1 ? this.#chunks[0] : concat(...this.#chunks)
    const out = all.subarray(0, n)
    const rest = all.subarray(n)
    this.#chunks = rest.length ? [rest] : []
    this.#len = rest.length
    return out
  }

  cancel(reason?: unknown): void { void this.#r.cancel(reason).catch(() => {}) }
}

async function readExact(br: ByteReader, n: number): Promise<Uint8Array> {
  const r = await br.read(n)
  if (!(r instanceof Uint8Array)) throw protoErr('handshake stream ended early')
  return r
}

export interface PqDialOptions extends DialOptions {}

/** Dials a PQ kps server over WebRTC. Resolves once the PQ handshake completes. */
export async function dial(addr: string, opts: PqDialOptions = {}): Promise<Connection> {
  const signal = opts.signal ?? AbortSignal.timeout(DEFAULT_TIMEOUT)
  const inner = await dialWebRTC(addr, { signal })
  return upgradeClient(inner, addr, { transport: TRANSPORT_WEBRTC, signal })
}

/**
 * Runs the client handshake over an established core Connection to `addr`
 * and returns the PQ connection. `transport` is 0x01 (WebRTC) or 0x02 (QUIC).
 */
export async function upgradeClient(
  inner: Connection, addr: string, opts: { transport: number; signal?: AbortSignal },
): Promise<Connection> {
  const digest = decodeCerthash(parseAddress(addr).certhash)
  const signal = opts.signal ?? AbortSignal.timeout(DEFAULT_TIMEOUT)
  const onAbort = () => { void inner.close({ code: 'timeout', message: 'kps pq: handshake timed out' }) }
  signal.addEventListener('abort', onAbort, { once: true })
  try {
    if (signal.aborted) throw new Error('kps pq: dial aborted')
    const hs = await inner.acceptStream({ signal })
    const br = new ByteReader(hs.readable.getReader())
    const writer = hs.writable.getWriter()

    // ServerIdentity = 0x01 || version || u16 cert_len || cert_der || 0x01 || pk
    const head = await readExact(br, 4)
    if (head[0] !== MSG_SERVER_IDENTITY) throw protoErr(`expected ServerIdentity, got ${head[0]}`)
    if (head[1] !== HANDSHAKE_VERSION) throw new PqError('unsupported', `handshake version ${head[1]}`)
    const certLen = (head[2] << 8) | head[3]
    const body = await readExact(br, certLen + 1)
    if (body[certLen] !== ALG_XWING) throw failHS(`unknown identity algorithm ${body[certLen]}`)
    const pk = await readExact(br, XWING_PK)
    const serverIdentity = concat(head, body, pk)
    const certDER = serverIdentity.subarray(4, 4 + certLen)
    const record = serverIdentity.subarray(4 + certLen)
    checkCertificate(certDER, record, digest)

    const chs = new ClientHandshake(opts.transport, serverIdentity, record)
    await writer.write(chs.clientHello)
    const sh = await readExact(br, SERVER_HELLO_SIZE)
    if (sh[0] !== MSG_SERVER_HELLO) throw protoErr(`expected ServerHello, got ${sh[0]}`)
    const { clientFinished, sessionSecret } = chs.processServerHello(sh)
    await writer.write(clientFinished)
    if (signal.aborted) throw new Error('kps pq: handshake timed out')
    const conn = new PqConnection(inner, sessionSecret, OPENER_CLIENT)
    void writer.close().catch(() => {})
    void conn.drainHandshake(br)
    return conn
  } catch (e) {
    void inner.close(reasonOf(e))
    throw e
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

class PqConnection implements Connection {
  readonly remoteAddress: { ip: string; port: number }
  #inner: Connection
  #session: Uint8Array
  #self: number
  #nextIdx = 0n
  #win = new ReplayWindow()
  #queue: Stream[] = []
  #waiters: { resolve: (s: Stream) => void; reject: (e: unknown) => void }[] = []
  #ended = false

  constructor(inner: Connection, session: Uint8Array, self: number) {
    this.#inner = inner
    this.#session = session
    this.#self = self
    this.remoteAddress = inner.remoteAddress
    void inner.closed.then(() => this.#end())
    void this.#acceptLoop()
  }

  get closed(): Promise<ConnCloseInfo> { return this.#inner.closed }
  get #peer(): number { return this.#self === OPENER_CLIENT ? OPENER_SERVER : OPENER_CLIENT }

  fail(e: unknown): void { void this.#inner.close(reasonOf(e)) }

  async drainHandshake(br: ByteReader): Promise<void> {
    try {
      const r = await br.read(1)
      if (r instanceof Uint8Array) this.fail(protoErr('bytes after the handshake'))
    } catch { /* stream torn down */ }
  }

  #end(): void {
    this.#ended = true
    for (const w of this.#waiters.splice(0)) w.reject(new Error('kps: connection closed'))
  }

  async #acceptLoop(): Promise<void> {
    for (;;) {
      let s: Stream
      try { s = await this.#inner.acceptStream() } catch { return }
      void this.#admit(s)
    }
  }

  async #admit(s: Stream): Promise<void> {
    const br = new ByteReader(s.readable.getReader())
    let idxBytes: Uint8Array | { eof: true }
    try { idxBytes = await br.read(8) } catch { return }
    if (!(idxBytes instanceof Uint8Array)) { void s.cancelRead({ code: 'protocol-error' }); return }
    const idx = new DataView(idxBytes.buffer, idxBytes.byteOffset, 8).getBigUint64(0)
    try { this.#win.accept(idx) } catch (e) { this.fail(e); return }
    const ps = new PqStream(this, s, br, this.#session, this.#peer, idx, this.#self)
    const w = this.#waiters.shift()
    if (w) w.resolve(ps)
    else this.#queue.push(ps)
  }

  async openStream(opts: OpenStreamOptions = {}): Promise<Stream> {
    const s = await this.#inner.openStream(opts)
    const idx = this.#nextIdx++
    const b = new Uint8Array(8)
    new DataView(b.buffer).setBigUint64(0, idx)
    const writer = s.writable.getWriter()
    await writer.write(b)
    return new PqStream(this, s, new ByteReader(s.readable.getReader()), this.#session, this.#self, idx, this.#self, writer)
  }

  acceptStream(opts: AcceptStreamOptions = {}): Promise<Stream> {
    const s = this.#queue.shift()
    if (s) return Promise.resolve(s)
    if (this.#ended) return Promise.reject(new Error('kps: connection closed'))
    return new Promise((resolve, reject) => {
      const w = { resolve, reject }
      this.#waiters.push(w)
      opts.signal?.addEventListener('abort', () => {
        const i = this.#waiters.indexOf(w)
        if (i >= 0) { this.#waiters.splice(i, 1); reject(opts.signal!.reason) }
      }, { once: true })
    })
  }

  close(reason?: KpsReason): Promise<void> { return this.#inner.close(reason) }

  // Datagrams are not part of the preview.
  sendDatagram(): Promise<void> {
    return Promise.reject(streamError({ code: 'unsupported', message: 'kps pq: datagrams are not supported in the preview' }))
  }

  receiveDatagram(opts?: { signal?: AbortSignal }): Promise<Uint8Array> {
    return new Promise((_, reject) => {
      void this.#inner.closed.then(() => reject(new Error('kps: connection closed')))
      opts?.signal?.addEventListener('abort', () => reject(opts.signal!.reason), { once: true })
    })
  }
}

class PqStream implements Stream {
  readonly readable: ReadableStream<Uint8Array>
  readonly writable: WritableStream<Uint8Array>
  #conn: PqConnection
  #inner: Stream
  #writer: WritableStreamDefaultWriter<Uint8Array>
  #w: RecordCipher
  #r: RecordCipher
  #br: ByteReader
  #writeEnded = false
  #chain: Promise<void> = Promise.resolve() // serializes every write to the inner stream

  constructor(conn: PqConnection, inner: Stream, br: ByteReader, session: Uint8Array,
    opener: number, idx: bigint, self: number, writer?: WritableStreamDefaultWriter<Uint8Array>) {
    this.#conn = conn
    this.#inner = inner
    this.#br = br
    this.#writer = writer ?? inner.writable.getWriter()
    const { c2s, s2c } = streamKeys(session, opener, idx)
    this.#w = new RecordCipher(self === OPENER_CLIENT ? c2s : s2c)
    this.#r = new RecordCipher(self === OPENER_CLIENT ? s2c : c2s)

    this.readable = new ReadableStream<Uint8Array>({
      pull: (ctrl) => this.#pull(ctrl),
      cancel: (reason) => { void this.cancelRead(reasonFrom(reason) ?? { code: 'cancelled' }) },
    }, { highWaterMark: 0 })

    this.writable = new WritableStream<Uint8Array>({
      write: (chunk) => this.#enqueue(() => this.#writeData(chunk)),
      close: () => this.closeWrite(),
      abort: (reason) => this.resetWrite(reasonFrom(reason) ?? { code: 'reset' }),
    })
  }

  get closed(): Promise<StreamCloseInfo> { return this.#inner.closed }

  #enqueue(fn: () => Promise<void>): Promise<void> {
    const p = this.#chain.then(fn)
    this.#chain = p.catch(() => {})
    return p
  }

  async #writeData(chunk: Uint8Array): Promise<void> {
    for (let off = 0; off < chunk.length;) {
      if (this.#writeEnded) throw streamError({ code: 'closed', message: 'kps pq: write half ended' })
      const recs: Uint8Array[] = []
      for (let i = 0; i < 4 && off < chunk.length; i++) {
        // Preview limit: keep the last counter value for the end record.
        if (this.#w.ctr >= MAX_RECORDS - 1) break
        const n = Math.min(chunk.length - off, MAX_RECORD_DATA)
        recs.push(await this.#w.seal(REC_DATA, chunk.subarray(off, off + n)))
        off += n
      }
      if (recs.length === 0) {
        this.#writeEnded = true
        void this.#inner.resetWrite({ code: 'internal-error', message: 'kps pq: 2^24-record preview limit' })
        throw streamError({ code: 'internal-error', message: 'kps pq: stream reached the 2^24-record preview limit' })
      }
      await this.#writer.write(recs.length === 1 ? recs[0] : concat(...recs))
    }
  }

  async #pull(ctrl: ReadableStreamDefaultController<Uint8Array>): Promise<void> {
    for (;;) {
      let header: Uint8Array | { eof: true; partial: boolean }
      let ct: Uint8Array | { eof: true; partial: boolean }
      try {
        header = await this.#br.read(HEADER)
        if (!(header instanceof Uint8Array)) { ctrl.error(streamError({ code: 'pq-truncated' })); return }
        let n: number
        try { n = checkHeader(header) } catch (e) { this.#conn.fail(e); ctrl.error(e); return }
        ct = await this.#br.read(n)
        if (!(ct instanceof Uint8Array)) { ctrl.error(streamError({ code: 'pq-truncated' })); return }
      } catch (e) {
        ctrl.error(e)
        return
      }
      let rec: { type: number; data: Uint8Array }
      try { rec = await this.#r.open(header, ct) } catch (e) { this.#conn.fail(e); ctrl.error(e); return }
      if (rec.type === REC_END) {
        ctrl.close()
        void this.#checkAfterEnd()
        return
      }
      if (rec.data.length) { ctrl.enqueue(rec.data.slice()); return }
    }
  }

  async #checkAfterEnd(): Promise<void> {
    try {
      const r = await this.#br.read(1)
      if (r instanceof Uint8Array) this.#conn.fail(protoErr('bytes after the end record'))
    } catch { /* stream torn down */ }
  }

  closeWrite(): Promise<void> {
    return this.#enqueue(async () => {
      if (this.#writeEnded) return
      this.#writeEnded = true
      await this.#writer.write(await this.#w.seal(REC_END, new Uint8Array(0)))
      await this.#writer.close()
    })
  }

  async cancelRead(reason?: KpsReason): Promise<void> {
    this.#br.cancel(reason)
    await this.#inner.cancelRead(reason)
  }

  async resetWrite(reason?: KpsReason): Promise<void> {
    this.#writeEnded = true
    await this.#inner.resetWrite(reason)
  }

  async close(reason?: KpsReason): Promise<void> {
    try { await this.closeWrite() } catch { /* ignore */ }
    try { await this.cancelRead(reason ?? { code: 'closed' }) } catch { /* ignore */ }
  }
}
