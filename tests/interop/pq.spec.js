import { test, expect } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const { goAddress, pqGoAddress, baseUrl } = JSON.parse(readFileSync(join(here, '.run-state.json'), 'utf8'))

// The post-quantum preview: the browser @kpstreams/pq client against the Go pq
// server, over a real RTCPeerConnection.
test.describe('pq preview', () => {
  test.beforeEach(async ({ page }) => {
    page.on('pageerror', err => console.error('[page error]', err))
    page.on('console', msg => { if (msg.type() === 'error') console.error('[page console]', msg.text()) })
    await page.goto(`${baseUrl}/pq.html`)
  })

  test('browser pq client echoes through the Go pq server', async ({ page }) => {
    const r = await page.evaluate(addr => window.runPqEcho(addr), pqGoAddress)
    console.log(`[pq] dial + handshake: ${r.dialMs.toFixed(0)} ms`)
    expect(r.ok).toBe(true)
  })

  test('browser pq client streams 4 MiB byte-exact', async ({ page }) => {
    const r = await page.evaluate(addr => window.runPqLarge(addr, 4 * 1024 * 1024 + 4321), pqGoAddress)
    console.log(`[pq] 4 MiB echo: ${r.ms.toFixed(0)} ms`)
    expect(r.ok).toBe(true)
  })

  test('browser pq client runs concurrent and sequential streams', async ({ page }) => {
    expect(await page.evaluate(addr => window.runPqConcurrent(addr, 8), pqGoAddress)).toBe(true)
  })

  test('browser pq client refuses a plain v1 server', async ({ page }) => {
    const r = await page.evaluate(addr => window.runPqAgainstPlain(addr), goAddress)
    expect(r).toMatch(/^failed:/)
  })
})
