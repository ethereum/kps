// KPS has no unidirectional streams (SPEC §6.1). A peer that opens one (for
// example a future client probing for an extension) must not have it surfaced
// from acceptStream: the Node QUIC connection refuses it with STOP_SENDING and
// carries on. These tests reach @infisical/quic directly to open the uni
// streams, since the KPS API (correctly) can't.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { listen } from '@kpstreams/server'
import { dial } from '@kpstreams/quic-client'
import { freeUdpPort, readAll } from './helpers.mjs'

// The same @infisical/quic instance the KPS packages load (hoisted).
const quic = createRequire(import.meta.url)('@infisical/quic')

const enc = (s) => new TextEncoder().encode(s)
const dec = (b) => new TextDecoder().decode(b)

// Capture the raw @infisical/quic connection behind the next dial / accept.
function captureClientConnection() {
  const orig = quic.QUICClient.createQUICClient
  return new Promise((resolve) => {
    quic.QUICClient.createQUICClient = async (...args) => {
      quic.QUICClient.createQUICClient = orig
      const c = await orig.apply(quic.QUICClient, args)
      resolve(c.connection)
      return c
    }
  })
}
function captureServerConnection() {
  const proto = quic.QUICServer.prototype
  const orig = proto.dispatchEvent
  const name = quic.events.EventQUICServerConnection.name
  return new Promise((resolve) => {
    proto.dispatchEvent = function (e) {
      if (e.type === name) { proto.dispatchEvent = orig; resolve(e.detail) }
      return orig.call(this, e)
    }
  })
}

async function startServer() {
  const idDir = mkdtempSync(join(tmpdir(), 'kps-it-uni-'))
  const srv = await listen({
    port: await freeUdpPort(), address: '127.0.0.1',
    certPath: join(idDir, 'cert.pem'), keyPath: join(idDir, 'key.pem'),
  })
  return {
    srv,
    address: srv.address('127.0.0.1'),
    async close() { await srv.close().catch(() => {}); rmSync(idDir, { recursive: true, force: true }) },
  }
}

// Open a raw uni stream, write `bytes` + FIN. STOP_SENDING may race the write.
async function sendUni(qc, bytes) {
  const s = qc.newStream('uni')
  const w = s.writable.getWriter()
  try { await w.write(bytes); await w.close() } catch { /* refused */ }
  return s
}

// Open a raw uni stream (no FIN) and wait until the peer's STOP_SENDING lands.
// We read quiche's view directly: once STOP_SENDING arrives quiche resets our
// send side (StreamStopped) and then forgets the stream (InvalidStreamState).
// @infisical/quic's writer doesn't observe this (a later write just hangs), so
// a write can't be used as the signal. A stream the peer keeps reading would
// instead keep reporting a capacity.
async function expectStopSending(qc) {
  const s = qc.newStream('uni')
  const w = s.writable.getWriter()
  await w.write(new Uint8Array(1024))
  w.releaseLock()
  const deadline = Date.now() + 5_000
  while (Date.now() < deadline) {
    try { qc.conn.streamCapacity(s.streamId) } catch (e) {
      if (/StreamStopped|InvalidStreamState/.test(e.message)) return
      throw e
    }
    await new Promise((r) => setTimeout(r, 10))
  }
  assert.fail('uni stream was never refused with STOP_SENDING')
}

async function sendBidi(stream, text) {
  const w = stream.writable.getWriter()
  await w.write(enc(text)); await w.close()
}

test('server refuses a client-opened uni stream and keeps accepting bidi streams', async () => {
  const server = await startServer()
  try {
    const raw = captureClientConnection()
    const conn = await dial(server.address)
    const sconn = await server.srv.accept()
    try {
      const qc = await raw
      await expectStopSending(qc)

      await sendBidi(await conn.openStream(), 'bidi-after-uni')
      const first = await sconn.acceptStream({ signal: AbortSignal.timeout(5_000) })
      assert.equal(dec(await readAll(first.readable)), 'bidi-after-uni')
    } finally { await conn.close() }
  } finally { await server.close() }
})

// quiche 0.18 (inside @infisical/quic) never collects a peer uni stream whose
// read side was shut down, so refused streams keep their slot until the
// connection closes. That only spends the peer's own uni-stream budget, which
// KPS doesn't use; bidi streams must be unaffected.
test('bidi streams still work after the peer exhausts its uni-stream budget', async () => {
  const server = await startServer()
  try {
    const raw = captureClientConnection()
    const conn = await dial(server.address)
    const sconn = await server.srv.accept()
    try {
      const qc = await raw
      for (let i = 0; i < 100; i++) await sendUni(qc, enc(`uni-${i}`))
      await sendBidi(await conn.openStream(), 'still-alive')
      const first = await sconn.acceptStream({ signal: AbortSignal.timeout(5_000) })
      assert.equal(dec(await readAll(first.readable)), 'still-alive')
    } finally { await conn.close() }
  } finally { await server.close() }
})

test('client refuses a server-opened uni stream and keeps accepting bidi streams', async () => {
  const server = await startServer()
  try {
    const raw = captureServerConnection()
    const conn = await dial(server.address)
    const sconn = await server.srv.accept()
    try {
      const qc = await raw
      await expectStopSending(qc)

      await sendBidi(await sconn.openStream(), 'bidi-after-uni')
      const first = await conn.acceptStream({ signal: AbortSignal.timeout(5_000) })
      assert.equal(dec(await readAll(first.readable)), 'bidi-after-uni')
    } finally { await conn.close() }
  } finally { await server.close() }
})
