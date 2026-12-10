import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { appendEvent, generateSealKeyPair, signSeal } from '../sign-chain.ts'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..')
const repoRoot = path.resolve(root, '../..')

function loadPlaywright() {
  const candidates = [
    path.join(repoRoot, 'node_modules'),
    path.join(repoRoot, 'velopact-waves/tools/audit2/pkg/node_modules'),
  ]
  for (const dir of candidates) {
    try {
      const req = createRequire(path.join(dir, 'package.json'))
      return req('playwright-core')
    } catch {
      try {
        const req = createRequire(path.join(dir, 'package.json'))
        return req('playwright')
      } catch {
        // try next
      }
    }
  }
  return null
}

describe('verify.html offline browser checks (W100a / N15)', () => {
  it('rejects all three negative vectors and accepts a genuine Ed25519-sealed room archive offline', async () => {
    const pw = loadPlaywright()
    assert.ok(pw, 'playwright / playwright-core is required to run browser verification of verify.html')

    const neg = JSON.parse(readFileSync(path.join(root, 'vectors-negative.json'), 'utf8'))
    const tmp = mkdtempSync(path.join(os.tmpdir(), 'vp-verify-html-'))
    const launchOpts = { headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] }
    if (process.env.VP_CHROME) launchOpts.executablePath = process.env.VP_CHROME
    else launchOpts.channel = 'chrome'

    const browser = await pw.chromium.launch(launchOpts)
    try {
      const ctx = await browser.newContext({ offline: true })
      const page = await ctx.newPage()
      const netRequests = []
      page.on('request', (r) => {
        if (!r.url().startsWith('file:')) netRequests.push(r.url())
      })

      await page.goto('file://' + path.join(root, 'verify.html'))

      const runCheck = async (pdfPath, archivePath, keysText) => {
        await page.setInputFiles('#pdf', pdfPath)
        await page.setInputFiles('#archive', archivePath)
        await page.fill('#keys', keysText)
        await page.click('#run')
        await page.waitForSelector('#out .verdict', { timeout: 5000 })
        return {
          text: await page.innerText('#out'),
          tone: await page.locator('#out .verdict').getAttribute('class'),
        }
      }

      const forgedPdf = Buffer.from(neg.pdfBase64, 'base64')
      const forgedPdfSha = createHash('sha256').update(forgedPdf).digest('hex')
      const forgedPdfPath = path.join(tmp, 'forged.pdf')
      writeFileSync(forgedPdfPath, forgedPdf)

      // 1. All 3 negative vectors MUST be rejected (never green / never VERIFIED OFFLINE)
      for (const c of neg.cases) {
        // Compute exact valid event hash chain dynamically if needed so we test seal rejection cleanly
        const ev1 = await appendEvent(null, 'room_created', 'sender', 1765360000000, {})
        const ev2 = await appendEvent(ev1, 'signed', 'signer:AAAAAAAA', 1765360100000, { docSha256: forgedPdfSha })
        const ev3 = await appendEvent(ev2, 'completed', 'system', 1765360200000, {})
        const archive = structuredClone(c.archive)
        archive.docSha256 = forgedPdfSha
        archive.events = [ev1, ev2, ev3]
        if (archive.seal?.record) {
          archive.seal.record.chainHead = ev3.hash
          if (c.id !== 'seal-other-doc') {
            archive.seal.record.finalSha256 = forgedPdfSha
          }
        }
        const archPath = path.join(tmp, `${c.id}.json`)
        writeFileSync(archPath, JSON.stringify(archive))
        const res = await runCheck(forgedPdfPath, archPath, c.provideKeys ? JSON.stringify(neg.keys) : '')
        assert.ok(!/\bok\b/.test(res.tone || ''), `Negative vector ${c.id} must not receive green ok class: ${res.text}`)
        assert.ok(!/VERIFIED OFFLINE/.test(res.text), `Negative vector ${c.id} must not say VERIFIED OFFLINE: ${res.text}`)
        assert.ok(!/JWK member|kty/i.test(res.text), `Negative vector ${c.id} must not crash on publicJwk: ${res.text}`)
      }

      // 2. Positive vector: genuine completed room archive with real Ed25519 signature MUST pass all 4 checks
      const genuinePdf = Buffer.from('%PDF-1.4\n% Genuine Velopact completed room\n%%EOF\n')
      const genuineSha = createHash('sha256').update(genuinePdf).digest('hex')
      const genuinePdfPath = path.join(tmp, 'genuine.pdf')
      writeFileSync(genuinePdfPath, genuinePdf)

      const ev1 = await appendEvent(null, 'room_created', 'sender', 1765360000000, { signers: 1 })
      const ev2 = await appendEvent(ev1, 'signed', 'signer:11111111', 1765360100000, { sha256: genuineSha })
      const ev3 = await appendEvent(ev2, 'completed', 'system', 1765360200000, { sha256: genuineSha })
      const { publicJwk, privatePkcs8B64 } = await generateSealKeyPair()
      const record = {
        roomId: 'GENUINEROOM12345678901',
        finalSha256: genuineSha,
        completedAt: 1765360200000,
        signerCount: 1,
        chainHead: ev3.hash,
      }
      const signature = await signSeal(privatePkcs8B64, record)
      const genuineArchivePath = path.join(tmp, 'genuine-archive.json')
      writeFileSync(
        genuineArchivePath,
        JSON.stringify({
          docSha256: genuineSha,
          events: [ev1, ev2, ev3],
          seal: { kid: '2026-12-test', signature, record },
        }),
      )
      const genuineKeys = JSON.stringify({
        keys: [{ kid: '2026-12-test', alg: 'Ed25519', use: 'sig', publicJwk }],
        current: '2026-12-test',
      })

      const pos = await runCheck(genuinePdfPath, genuineArchivePath, genuineKeys)
      assert.match(pos.text, /VERIFIED OFFLINE/)
      assert.match(pos.text, /Key fingerprint \(keyCheck\): [A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}/)
      assert.equal((pos.text.match(/\bPASS\b/g) || []).length, 4, `Expected 4 PASS lines, got:\n${pos.text}`)
      assert.equal(netRequests.length, 0, `verify.html must make 0 network requests, saw: ${netRequests.join(', ')}`)
    } finally {
      await browser.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
