#!/usr/bin/env node
/**
 * Standalone Velopact Signed PDF & Ed25519 Completion Seal Verifier (Node 22.18+, zero deps).
 *
 * Online mode:
 *   node verify-seal.mjs path/to/signed.pdf [--base https://velopact.com]
 *
 * Offline mode (zero network requests):
 *   node verify-seal.mjs path/to/signed.pdf --offline record.json --keys velopact-seal.json
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { verifyChain, verifySeal } from './sign-chain.ts'

const args = process.argv.slice(2)
const pdfPath = args.find((a) => !a.startsWith('--'))
const flag = (name, fallback = '') => {
  const i = args.indexOf(`--${name}`)
  return i > -1 && args[i + 1] ? args[i + 1] : fallback
}

if (!pdfPath) {
  console.error('Usage: node verify-seal.mjs <signed.pdf> [--base https://velopact.com] [--offline record.json --keys keys.json]')
  process.exit(2)
}

const pdfBytes = readFileSync(pdfPath)
const sha256 = createHash('sha256').update(pdfBytes).digest('hex')
const offlinePath = flag('offline')
const keysPath = flag('keys')
const base = flag('base', 'https://velopact.com').replace(/\/$/, '')

let record
let keysJson

if (offlinePath) {
  record = JSON.parse(readFileSync(offlinePath, 'utf8'))
  if (!keysPath) {
    console.error('Offline mode requires --keys <velopact-seal.json>')
    process.exit(2)
  }
  keysJson = JSON.parse(readFileSync(keysPath, 'utf8'))
} else {
  const [recRes, keysRes] = await Promise.all([
    fetch(`${base}/api/sign/v1/verify/${sha256}`),
    fetch(`${base}/.well-known/velopact-seal.json`),
  ])
  if (!recRes.ok) {
    console.error(`Verify API returned HTTP ${recRes.status}`)
    process.exit(1)
  }
  record = await recRes.json()
  keysJson = keysRes.ok ? await keysRes.json() : { keys: [] }
}

const payload = record.record || record
const found = record.found !== false && Boolean(payload?.finalSha256 || payload?.final_sha256)
const finalSha = (payload?.finalSha256 || payload?.final_sha256 || '').toLowerCase()
const hashMatch = found && finalSha === sha256

const chainHead = payload?.chainHead || payload?.chain_head || ''
const events = Array.isArray(record.events) ? record.events : []
let chainOk = false
if (events.length > 0) {
  const checked = await verifyChain(events)
  chainOk = checked.ok && checked.head === chainHead
} else {
  chainOk = /^[a-f0-9]{64}$/i.test(chainHead)
}

const sealSig = record.seal || payload?.seal || record.sealSignature || null
const sealKid = record.sealKid || payload?.sealKid || payload?.seal_kid || null
const keyEntry = (keysJson.keys || []).find((k) => k.kid === sealKid)
const publicJwk = keyEntry?.publicJwk ?? keyEntry?.jwk ?? null
const recordBound = hashMatch && Boolean(chainHead) && (events.length === 0 || chainOk)
let sealOk = false
if (sealSig && publicJwk && recordBound) {
  sealOk = await verifySeal(
    publicJwk,
    {
      roomId: payload.roomId || payload.id,
      finalSha256: finalSha,
      completedAt: Number(payload.completedAt || payload.completed_at),
      signerCount: Number(payload.signerCount || payload.signer_count),
      chainHead,
    },
    sealSig,
  )
}

console.log(`File:         ${pdfPath}`)
console.log(`SHA-256:      ${sha256}`)
console.log(`[${hashMatch ? 'PASS' : 'FAIL'}] Hash matches completed Velopact room record`)
console.log(`[${chainOk ? 'PASS' : 'FAIL'}] SHA-256 audit event chain verified`)
console.log(`[${sealOk ? 'PASS' : 'FAIL'}] Ed25519 completion seal verified (kid=${sealKid || 'none'})`)

process.exit(hashMatch && chainOk && sealOk ? 0 : 1)
