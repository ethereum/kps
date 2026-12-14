// Reproduces the Go test vectors (libs/go/pq/testdata/vectors.json) byte for
// byte: certificate rules, ClientHello, ClientFinished, session secret,
// stream keys and records.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  ClientHandshake, checkCertificate, commitmentCN, streamKeys, RecordCipher, ReplayWindow,
} from '../dist/index.js'
import { decodeCerthash } from '@kpstreams/core'

const path = fileURLToPath(new URL('../../../../go/pq/testdata/vectors.json', import.meta.url))
const { vectors } = JSON.parse(readFileSync(path, 'utf8'))
const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'))
const toHex = (b) => Buffer.from(b).toString('hex')

for (const v of vectors) {
  test(`vector transport=${v.transport}`, async () => {
    const certDER = hex(v.cert_der)
    const record = hex(v.identity_record)
    assert.equal(commitmentCN(record), v.commitment_cn)
    checkCertificate(certDER, record, decodeCerthash(v.certhash))

    const si = hex(v.server_identity)
    const chs = new ClientHandshake(v.transport, si, record, hex(v.client_eph_seed), hex(v.client_encap_seed))
    assert.equal(toHex(chs.clientHello), v.client_hello)
    const { clientFinished, sessionSecret } = chs.processServerHello(hex(v.server_hello))
    assert.equal(toHex(clientFinished), v.client_finished)
    assert.equal(toHex(sessionSecret), v.session_secret)

    for (const st of v.streams) {
      const { c2s, s2c } = streamKeys(sessionSecret, st.opener, BigInt(st.index))
      assert.equal(toHex(c2s), st.k_c2s)
      assert.equal(toHex(s2c), st.k_s2c)
      const seal = { c2s: new RecordCipher(c2s), s2c: new RecordCipher(s2c) }
      const open = { c2s: new RecordCipher(c2s), s2c: new RecordCipher(s2c) }
      for (const r of st.records) {
        assert.equal(seal[r.direction].ctr, r.counter)
        assert.equal(toHex(await seal[r.direction].seal(r.type, hex(r.data))), r.record)
        const rec = hex(r.record)
        const got = await open[r.direction].open(rec.subarray(0, 2), rec.subarray(2))
        assert.equal(got.type, r.type)
        assert.equal(toHex(got.data), r.data)
      }
    }
  })
}

test('certificate rules reject mismatches', () => {
  const v = vectors[0]
  const certDER = hex(v.cert_der)
  const record = hex(v.identity_record)
  const digest = decodeCerthash(v.certhash)
  const badRecord = record.slice(); badRecord[100] ^= 1
  assert.throws(() => checkCertificate(certDER, badRecord, digest), { code: 'pq-handshake-failed' })
  const badDigest = digest.slice(); badDigest[0] ^= 1
  assert.throws(() => checkCertificate(certDER, record, badDigest), { code: 'pq-handshake-failed' })
})

test('tampered ServerHello confirmation is rejected', () => {
  const v = vectors[0]
  const chs = new ClientHandshake(v.transport, hex(v.server_identity), hex(v.identity_record), hex(v.client_eph_seed), hex(v.client_encap_seed))
  const sh = hex(v.server_hello); sh[sh.length - 1] ^= 1
  assert.throws(() => chs.processServerHello(sh), { code: 'pq-handshake-failed' })
})

test('flipped record byte fails authentication', async () => {
  const st = vectors[0].streams[0]
  const rec = hex(st.records[0].record); rec[5] ^= 0x40
  await assert.rejects(new RecordCipher(hex(st.k_c2s)).open(rec.subarray(0, 2), rec.subarray(2)), { code: 'pq-handshake-failed' })
})

test('replay window', () => {
  const w = new ReplayWindow()
  const W = 65536n
  w.accept(0n)
  assert.throws(() => w.accept(0n), { code: 'protocol-error' })
  w.accept(2n); w.accept(1n)
  assert.throws(() => w.accept(1n))
  w.accept(W + 1n)
  assert.throws(() => w.accept(1n))
  w.accept(3n)
  assert.throws(() => w.accept(3n))
  w.accept(3n * W)
  assert.throws(() => w.accept(2n * W))
  w.accept(2n * W + 1n)
})
