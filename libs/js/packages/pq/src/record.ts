// Record layer (docs/pq-preview.md): record = u16 header || AES-256-GCM
// ciphertext; the header is the ciphertext length and the AAD; plaintext =
// type || data; nonce = 96-bit big-endian per-direction record counter.

import { expandLabel, protoErr, failHS, concat } from './handshake.js'

export const REC_DATA = 0x00
export const REC_END = 0x01
export const MAX_RECORD_DATA = 16384
const TAG = 16
const MIN_CT = 1 + TAG
const MAX_CT = 1 + MAX_RECORD_DATA + TAG
export const HEADER = 2
// Preview limit: no key update; a writer stops at 2^24 records on a stream.
export const MAX_RECORDS = 2 ** 24

export const OPENER_CLIENT = 0x01
export const OPENER_SERVER = 0x02

/** k_c2s and k_s2c for the stream opened by `opener` with index `idx`. */
export function streamKeys(session: Uint8Array, opener: number, idx: bigint): { c2s: Uint8Array; s2c: Uint8Array } {
  const ctx = new Uint8Array(9)
  ctx[0] = opener
  new DataView(ctx.buffer).setBigUint64(1, idx)
  return { c2s: expandLabel(session, 'stream c2s', ctx, 32), s2c: expandLabel(session, 'stream s2c', ctx, 32) }
}

/** Seals or opens the records of one direction of one stream. Calls must not overlap. */
export class RecordCipher {
  #key: Promise<CryptoKey>
  ctr = 0

  constructor(raw: Uint8Array) {
    this.#key = crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt'])
  }

  #nonce(): Uint8Array {
    const n = new Uint8Array(12)
    const dv = new DataView(n.buffer)
    dv.setUint32(4, Math.floor(this.ctr / 2 ** 32))
    dv.setUint32(8, this.ctr >>> 0)
    return n
  }

  async seal(type: number, data: Uint8Array): Promise<Uint8Array> {
    const ctLen = 1 + data.length + TAG
    const header = new Uint8Array([ctLen >> 8, ctLen & 0xff])
    const pt = new Uint8Array(1 + data.length)
    pt[0] = type
    pt.set(data, 1)
    const iv = this.#nonce()
    this.ctr++
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: header as BufferSource, tagLength: 128 },
      await this.#key, pt as BufferSource))
    return concat(header, ct)
  }

  async open(header: Uint8Array, ct: Uint8Array): Promise<{ type: number; data: Uint8Array }> {
    const iv = this.#nonce()
    let pt: Uint8Array
    try {
      pt = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv as BufferSource, additionalData: header as BufferSource, tagLength: 128 },
        await this.#key, ct as BufferSource))
    } catch {
      throw failHS('record authentication failed')
    }
    this.ctr++
    if (pt[0] !== REC_DATA && pt[0] !== REC_END) throw protoErr(`unknown record type ${pt[0]}`)
    if (pt[0] === REC_END && pt.length !== 1) throw protoErr('end record carries data')
    return { type: pt[0], data: pt.subarray(1) }
  }
}

/** Validates a record header; returns the ciphertext length. */
export function checkHeader(h: Uint8Array): number {
  const v = (h[0] << 8) | h[1]
  if (v & 0x8000) throw protoErr('record header reserved bit set')
  if (v < MIN_CT || v > MAX_CT) throw protoErr(`record length ${v} out of range`)
  return v
}

/** Stream indexes accepted from one opener: rejects reuse and anything at or below highest − W. */
export class ReplayWindow {
  static readonly SIZE = 65536n
  #seen = false
  #highest = 0n
  #bits = new Uint32Array(Number(ReplayWindow.SIZE / 32n))

  #pos(i: bigint): [number, number] {
    const j = Number(i % ReplayWindow.SIZE)
    return [j >>> 5, 1 << (j & 31)]
  }

  #clear(i: bigint): void {
    const [w, m] = this.#pos(i)
    this.#bits[w] &= ~m
  }

  accept(idx: bigint): void {
    if (!this.#seen) {
      this.#seen = true
      this.#highest = idx
    } else if (idx > this.#highest) {
      if (idx - this.#highest >= ReplayWindow.SIZE) this.#bits.fill(0)
      else for (let i = this.#highest + 1n; i <= idx; i++) this.#clear(i)
      this.#highest = idx
    } else if (this.#highest - idx >= ReplayWindow.SIZE) {
      throw protoErr(`stream index ${idx} is below the replay window`)
    }
    const [w, m] = this.#pos(idx)
    if (this.#bits[w] & m) throw protoErr(`stream index ${idx} reused`)
    this.#bits[w] |= m
  }
}
