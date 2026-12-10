import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { deriveRoom, decryptBlob, encryptBlob, sha256Hex, unb64u } from '../sign-crypto.ts'
import { appendEvent, generateSealKeyPair, verifyChain, signSeal, verifySeal } from '../sign-chain.ts'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..')

describe('@velopact/sign-crypto standalone suite', () => {
  it('matches sign-v1 reference vectors and chain', async () => {
    const vectors = JSON.parse(readFileSync(path.join(root, 'vectors.json'), 'utf8'))
    const derived = await deriveRoom(vectors.crypto.roomId, unb64u(vectors.crypto.roomKey))
    assert.equal(derived.readToken, vectors.crypto.readToken)
    assert.equal(derived.statusToken, vectors.crypto.statusToken)
    assert.equal(derived.readHash, vectors.crypto.readHash)
    assert.equal(derived.statusHash, vectors.crypto.statusHash)

    const pt = new TextEncoder().encode('Velopact open crypto check')
    const ct = await encryptBlob(derived.docKey, vectors.crypto.roomId, 'doc', 0, pt)
    const out = await decryptBlob(derived.docKey, vectors.crypto.roomId, 'doc', 0, ct)
    assert.equal(await sha256Hex(out), await sha256Hex(pt))

    const chainCheck = await verifyChain(vectors.chain.events)
    assert.equal(chainCheck.ok, true)
  })

  it('verifies a signed PDF offline with verify-seal.mjs (3 PASS checkmarks)', async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), 'vp-verify-'))
    try {
      const pdfBytes = Buffer.from('%PDF-1.4\n% Velopact offline seal verification test\n%%EOF\n')
      const pdfFile = path.join(tmp, 'signed.pdf')
      writeFileSync(pdfFile, pdfBytes)
      const finalSha256 = createHash('sha256').update(pdfBytes).digest('hex')
      const roomId = 'ABCDEFGHIJKLMNOPQRSTUV'
      const ev1 = await appendEvent(null, 'room_created', 'sender', 1733700000000, { signers: 1 })
      const ev2 = await appendEvent(ev1, 'signed', 's1', 1733700060000, { sha256: finalSha256 })
      const ev3 = await appendEvent(ev2, 'completed', 'system', 1733700060000, { sha256: finalSha256 })
      const events = [ev1, ev2, ev3]
      const checked = await verifyChain(events)
      assert.equal(checked.ok, true)
      assert.equal(checked.head, ev3.hash)

      const { publicJwk, privatePkcs8B64 } = await generateSealKeyPair()
      const sealRecord = { roomId, finalSha256, completedAt: 1733700060000, signerCount: 1, chainHead: ev3.hash }
      const seal = await signSeal(privatePkcs8B64, sealRecord)
      assert.equal(await verifySeal(publicJwk, sealRecord, seal), true)

      const recFile = path.join(tmp, 'record.json')
      const keysFile = path.join(tmp, 'keys.json')
      writeFileSync(recFile, JSON.stringify({ found: true, record: sealRecord, events, seal, sealKid: 'test-kid-1' }))
      writeFileSync(keysFile, JSON.stringify({ keys: [{ kid: 'test-kid-1', publicJwk }] }))

      const out = execFileSync(process.execPath, [path.join(root, 'verify-seal.mjs'), pdfFile, '--offline', recFile, '--keys', keysFile], { encoding: 'utf8' })
      assert.match(out, /\[PASS\] Hash matches completed Velopact room record/)
      assert.match(out, /\[PASS\] SHA-256 audit event chain verified/)
      assert.match(out, /\[PASS\] Ed25519 completion seal verified/)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
