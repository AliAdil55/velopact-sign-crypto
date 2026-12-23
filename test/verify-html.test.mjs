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

      // 3. W101 ZIP check: genuine v2 archive ZIP yields identical VERIFIED OFFLINE + key fingerprint + bundled-key note
      const { buildOfflineArchiveBundle } = await import('../../../shared/archive-bundle.ts')
      const verifyHtmlSource = readFileSync(path.join(root, 'verify.html'), 'utf8')
      const bundle = await buildOfflineArchiveBundle({
        roomId: record.roomId,
        title: 'Genuine Contract',
        status: 'completed',
        pdfBytes: new Uint8Array(genuinePdf),
        docSha256: genuineSha,
        events: [ev1, ev2, ev3],
        chainHead: ev3.hash,
        chainValid: true,
        completedAt: record.completedAt,
        signerCount: 1,
        seal: { kid: '2026-12-test', signature, record },
        sealValid: true,
        sealKeysJson: genuineKeys,
        verifyHtml: verifyHtmlSource,
      })
      const zipPath = path.join(tmp, bundle.archiveFileName)
      writeFileSync(zipPath, bundle.zipBytes)

      // Fresh page load so #pdf/#archive inputs are empty and ONLY #zip is used
      await page.goto('file://' + path.join(root, 'verify.html'))
      await page.setInputFiles('#zip', zipPath)
      await page.waitForSelector('#out .verdict', { timeout: 5000 })
      const zipText = await page.innerText('#out')
      assert.match(zipText, /VERIFIED OFFLINE/)
      assert.match(zipText, /These keys came with the archive\. Compare the fingerprint with velopact\.com or the public log\./)
      assert.equal((zipText.match(/\bPASS\b/g) || []).length, 4, `Expected 4 PASS lines from ZIP, got:\n${zipText}`)

      // Fingerprint from ZIP must match fingerprint from 3 separate files
      const fpSeparate = pos.text.match(/Key fingerprint \(keyCheck\): ([A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4})/)?.[1]
      const fpZip = zipText.match(/Key fingerprint \(keyCheck\): ([A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4})/)?.[1]
      assert.ok(fpSeparate && fpSeparate === fpZip, `Fingerprint mismatch: ${fpSeparate} vs ${fpZip}`)

      if (process.env.W101_SCREENSHOT_OUT) {
        await page.screenshot({ path: process.env.W101_SCREENSHOT_OUT, fullPage: true })
      }

      // 4. 1-byte tampered PDF inside ZIP MUST fail
      const tamperedPdf = Buffer.from(genuinePdf)
      tamperedPdf[tamperedPdf.length - 4] ^= 0x01
      const tamperedBundle = await buildOfflineArchiveBundle({
        roomId: record.roomId,
        title: 'Tampered Contract',
        status: 'completed',
        pdfBytes: new Uint8Array(tamperedPdf),
        docSha256: genuineSha,
        events: [ev1, ev2, ev3],
        chainHead: ev3.hash,
        chainValid: true,
        completedAt: record.completedAt,
        signerCount: 1,
        seal: { kid: '2026-12-test', signature, record },
        sealValid: true,
        sealKeysJson: genuineKeys,
        verifyHtml: verifyHtmlSource,
      })
      const tamperedZipPath = path.join(tmp, 'tampered.zip')
      writeFileSync(tamperedZipPath, tamperedBundle.zipBytes)
      await page.goto('file://' + path.join(root, 'verify.html'))
      await page.setInputFiles('#zip', tamperedZipPath)
      await page.waitForSelector('#out .verdict', { timeout: 5000 })
      const tamText = await page.innerText('#out')
      assert.match(tamText, /VERIFICATION FAILED/)
      assert.ok(!/VERIFIED OFFLINE/.test(tamText))

      // 5. Legacy archive without seal shows clear explanation (W101 Step 7)
      const legacyBundle = await buildOfflineArchiveBundle({
        roomId: record.roomId,
        title: 'Legacy Archive',
        status: 'completed',
        pdfBytes: new Uint8Array(genuinePdf),
        docSha256: genuineSha,
        events: [ev1, ev2, ev3],
        chainHead: ev3.hash,
        chainValid: true,
        completedAt: record.completedAt,
        signerCount: 1,
        seal: null,
        sealValid: null,
        sealKeysJson: genuineKeys,
        verifyHtml: verifyHtmlSource,
      })
      const legacyZipPath = path.join(tmp, 'legacy-no-seal.zip')
      writeFileSync(legacyZipPath, legacyBundle.zipBytes)
      await page.goto('file://' + path.join(root, 'verify.html'))
      await page.setInputFiles('#zip', legacyZipPath)
      await page.waitForSelector('#out .verdict', { timeout: 5000 })
      const legacyText = await page.innerText('#out')
      assert.match(
        legacyText,
        /NOT VERIFIED\. This archive was made by an older tool and has no seal\. Download it again from the room\./,
      )

      // 6. W102 log-proof.json inside ZIP: valid proof yields 5th PASS line; tampered proof fails
      assert.match(zipText, /Log proof not included yet/)
      const { logLeaf, merkleProof, merkleRoot } = await import('../../../src/sign/extras.ts')
      const { sealMessage, signText } = await import('../sign-chain.ts')
      const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('')
      const msg1 = sealMessage(record)
      const leaves = [
        logLeaf(msg1, signature),
        logLeaf('velopact-seal-v1\nroom:OTHERROOM1234567890123\ndoc:' + 'b'.repeat(64) + '\nat:2026-12-10T10:00:00.000Z\nsigners:1\nchain:' + 'c'.repeat(64), 'dummy-seal-2'),
      ]
      const dayRoot = toHex(await merkleRoot(leaves))
      const dayProof = (await merkleProof(leaves, 0)).map(toHex)
      const genesis = '0'.repeat(64)
      const daySig = await signText(
        privatePkcs8B64,
        ['velopact-log-day-v1', 'day:2026-12-10', 'count:2', 'root:' + dayRoot, 'prev:' + genesis].join('\n'),
      )
      const validLogProof = {
        v: 1,
        day: '2026-12-10',
        index: 0,
        count: 2,
        size: 2,
        root: dayRoot,
        prevRoot: genesis,
        signature: daySig,
        kid: '2026-12-test',
        closedAt: 1796947800000,
        proof: dayProof,
      }
      const bundleWithLog = await buildOfflineArchiveBundle({
        roomId: record.roomId,
        title: 'Logged Contract',
        status: 'completed',
        pdfBytes: new Uint8Array(genuinePdf),
        docSha256: genuineSha,
        events: [ev1, ev2, ev3],
        chainHead: ev3.hash,
        chainValid: true,
        completedAt: record.completedAt,
        signerCount: 1,
        seal: { kid: '2026-12-test', signature, record },
        sealValid: true,
        sealKeysJson: genuineKeys,
        verifyHtml: verifyHtmlSource,
        extraFiles: [{ name: 'log-proof.json', data: new TextEncoder().encode(JSON.stringify(validLogProof)) }],
      })
      const loggedZipPath = path.join(tmp, 'with-log-proof.zip')
      writeFileSync(loggedZipPath, bundleWithLog.zipBytes)
      await page.goto('file://' + path.join(root, 'verify.html'))
      await page.setInputFiles('#zip', loggedZipPath)
      await page.waitForSelector('#out .verdict', { timeout: 5000 })
      const loggedText = await page.innerText('#out')
      assert.match(loggedText, /VERIFIED OFFLINE/)
      assert.match(loggedText, /PASS\s+Included in public log for 2026-12-10/)
      assert.equal((loggedText.match(/\bPASS\b/g) || []).length, 5, `Expected 5 PASS lines with log proof, got:\n${loggedText}`)

      // Tampered log proof inside ZIP MUST fail
      const badLogProof = { ...validLogProof, root: 'f'.repeat(64) }
      const bundleBadLog = await buildOfflineArchiveBundle({
        roomId: record.roomId,
        title: 'Bad Log Contract',
        status: 'completed',
        pdfBytes: new Uint8Array(genuinePdf),
        docSha256: genuineSha,
        events: [ev1, ev2, ev3],
        chainHead: ev3.hash,
        chainValid: true,
        completedAt: record.completedAt,
        signerCount: 1,
        seal: { kid: '2026-12-test', signature, record },
        sealValid: true,
        sealKeysJson: genuineKeys,
        verifyHtml: verifyHtmlSource,
        extraFiles: [{ name: 'log-proof.json', data: new TextEncoder().encode(JSON.stringify(badLogProof)) }],
      })
      const badLogZipPath = path.join(tmp, 'bad-log-proof.zip')
      writeFileSync(badLogZipPath, bundleBadLog.zipBytes)
      await page.goto('file://' + path.join(root, 'verify.html'))
      await page.setInputFiles('#zip', badLogZipPath)
      await page.waitForSelector('#out .verdict', { timeout: 5000 })
      const badLogText = await page.innerText('#out')
      assert.match(badLogText, /VERIFICATION FAILED/)
      assert.match(badLogText, /FAIL\s+Public log proof invalid/)

      assert.equal(netRequests.length, 0, `verify.html must make 0 network requests, saw: ${netRequests.join(', ')}`)
    } finally {
      await browser.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
