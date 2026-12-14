// The client side of the PQ preview handshake (docs/pq-preview.md): message
// encoding, the certificate rules, and the key schedule. Pure functions, no
// I/O, so the Go test vectors can drive them with fixed seeds.

import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { hmac } from '@noble/hashes/hmac.js'
import { extract, expand } from '@noble/hashes/hkdf.js'
import { parseCertSubjectCN } from './der.js'

export const MSG_SERVER_IDENTITY = 0x01
export const MSG_CLIENT_HELLO = 0x02
export const MSG_SERVER_HELLO = 0x03
export const MSG_CLIENT_FINISHED = 0x04
export const HANDSHAKE_VERSION = 1
export const ALG_XWING = 0x01

export const TRANSPORT_WEBRTC = 0x01
export const TRANSPORT_QUIC = 0x02

export const XWING_PK = 1216
export const XWING_CT = 1120
export const CONFIRM = 32
export const SERVER_HELLO_SIZE = 1 + XWING_CT + CONFIRM

const te = new TextEncoder()

// A handshake failure, carrying the code the connection is closed with.
export class PqError extends Error {
  readonly code: 'pq-handshake-failed' | 'protocol-error' | 'unsupported'
  constructor(code: PqError['code'], message: string) {
    super(`kps pq: ${message}`)
    this.code = code
  }
}

export const failHS = (m: string) => new PqError('pq-handshake-failed', m)
export const protoErr = (m: string) => new PqError('protocol-error', m)

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) { out.set(p, o); o += p.length }
  return out
}

function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

function b64url(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** base64url-nopad(SHA-256("kps pq identity v1" || record)). */
export function commitmentCN(record: Uint8Array): string {
  return b64url(sha256(concat(te.encode('kps pq identity v1'), record)))
}

/** HKDF-Expand-SHA-256(secret, u16 n || u8 len(L) || L || u8 len(ctx) || ctx, n), L = "kps pq " || label. */
export function expandLabel(secret: Uint8Array, label: string, ctx: Uint8Array, n: number): Uint8Array {
  const l = te.encode('kps pq ' + label)
  const info = concat(new Uint8Array([n >> 8, n & 0xff, l.length]), l, new Uint8Array([ctx.length]), ctx)
  return expand(sha256, secret, info, n)
}

/** The running transcript hash T(i) = SHA-256(prefix || msg_1 || ... || msg_i). */
class Transcript {
  #h = sha256.create()
  constructor(transport: number) {
    this.#h.update(concat(te.encode('kps pq v1'), new Uint8Array([transport])))
  }
  add(msg: Uint8Array): void { this.#h.update(msg) }
  sum(): Uint8Array { return this.#h.clone().digest() }
}

/**
 * Applies the client's pinning rules to a ServerIdentity: SHA-256(cert_der)
 * is the pinned digest, Subject and Issuer are exactly one CN, and that CN
 * commits to the identity record.
 */
export function checkCertificate(certDER: Uint8Array, record: Uint8Array, pinnedDigest: Uint8Array): void {
  if (!eq(sha256(certDER), pinnedDigest)) throw failHS('certificate does not match the certhash')
  let cn: string
  try {
    cn = parseCertSubjectCN(certDER)
  } catch (e) {
    throw failHS((e as Error).message)
  }
  if (cn.length !== 43 || !/^[A-Za-z0-9_-]+$/.test(cn)) throw failHS('certificate CN is not a 43-character commitment')
  if (!eq(te.encode(cn), te.encode(commitmentCN(record)))) {
    throw failHS('certificate CN is not the commitment to the identity record')
  }
}

export class ClientHandshake {
  #tr: Transcript
  #esk: Uint8Array
  #ssS: Uint8Array
  readonly clientHello: Uint8Array

  /**
   * Builds ClientHello from a verified ServerIdentity. ephSeed (32 bytes)
   * derives the ephemeral key pair; encapSeed (64 bytes) is the randomness for
   * the encapsulation to the static key.
   */
  constructor(transport: number, serverIdentity: Uint8Array, record: Uint8Array, ephSeed?: Uint8Array, encapSeed?: Uint8Array) {
    let enc: { cipherText: Uint8Array; sharedSecret: Uint8Array }
    try {
      // encapsulate runs the ML-KEM encapsulation key check (FIPS 203 §7.2).
      enc = xwing.encapsulate(record.subarray(1), encapSeed)
    } catch (e) {
      throw failHS(`server static key: ${(e as Error).message}`)
    }
    const eph = xwing.keygen(ephSeed)
    this.#esk = eph.secretKey
    this.#ssS = enc.sharedSecret
    this.clientHello = concat(new Uint8Array([MSG_CLIENT_HELLO, HANDSHAKE_VERSION]), eph.publicKey, enc.cipherText)
    this.#tr = new Transcript(transport)
    this.#tr.add(serverIdentity)
    this.#tr.add(this.clientHello)
  }

  /** Checks ServerHello; returns ClientFinished and the session secret. */
  processServerHello(sh: Uint8Array): { clientFinished: Uint8Array; sessionSecret: Uint8Array } {
    const ctE = sh.subarray(1, 1 + XWING_CT)
    const got = sh.subarray(1 + XWING_CT)
    const tCH = this.#tr.sum()
    const ssE = xwing.decapsulate(ctE, this.#esk)
    const master = extract(sha256, ssE, extract(sha256, this.#ssS, new Uint8Array(32)))
    const confirmS = hmac(sha256, expandLabel(master, 's confirm', new Uint8Array(0), 32), concat(tCH, ctE))
    if (!eq(got, confirmS)) throw failHS('server confirmation failed')
    this.#tr.add(sh)
    const tSH = this.#tr.sum()
    const confirmC = hmac(sha256, expandLabel(master, 'c confirm', new Uint8Array(0), 32), tSH)
    return {
      clientFinished: concat(new Uint8Array([MSG_CLIENT_FINISHED]), confirmC),
      sessionSecret: expandLabel(master, 'session', tSH, 32),
    }
  }
}
