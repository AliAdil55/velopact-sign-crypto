#!/usr/bin/env node
/**
 * open/velopact-sign-crypto/verify-audit.mjs (W71)
 * Standalone offline verifier for Velopact workspace audit log JSON exports.
 * Zero external dependencies (Node 20+ WebCrypto). Supports full logs and pruned logs (>365d).
 *
 * Usage:
 *   node verify-audit.mjs <audit-export.json>
 */
import { readFileSync } from 'node:fs'

const te = new TextEncoder()

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', te.encode(str))
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
}

function eventHash(e) {
  return sha256Hex(`${e.prevHash}\n${e.seq}\n${e.action}\n${e.actorAccountId}\n${e.at}\n${e.data}`)
}

async function main() {
  const filePath = process.argv[2]
  if (!filePath) {
    process.stderr.write('Usage: node verify-audit.mjs <audit-export.json>\n')
    process.exit(2)
  }

  const raw = JSON.parse(readFileSync(filePath, 'utf8'))
  const entries = Array.isArray(raw) ? raw : Array.isArray(raw.entries) ? raw.entries : null
  if (!entries) {
    process.stderr.write('[FAIL] Export JSON does not contain an entries array.\n')
    process.exit(1)
  }

  if (entries.length === 0) {
    process.stdout.write('[PASS] 0 entries, chain intact\n')
    process.exit(0)
  }

  const sorted = [...entries].sort((a, b) => Number(a.seq) - Number(b.seq))
  let expectedPrev = sorted[0].prevHash ?? sorted[0].prev_hash
  let expectedSeq = Number(sorted[0].seq)

  for (const row of sorted) {
    const seq = Number(row.seq)
    const prevHash = row.prevHash ?? row.prev_hash
    const actorAccountId = row.actorAccountId ?? row.actor_account_id ?? row.actor
    const action = row.action ?? row.type
    const at = Number(row.at)
    const data = typeof row.data === 'string' ? row.data : JSON.stringify(row.data ?? {})
    const hash = row.hash

    if (seq !== expectedSeq || prevHash !== expectedPrev) {
      process.stderr.write(`[FAIL] Chain link mismatch at seq ${seq} (expected seq ${expectedSeq})\n`)
      process.exit(1)
    }
    const computed = await eventHash({ seq, action, actorAccountId, at, data, prevHash })
    if (computed !== hash) {
      process.stderr.write(`[FAIL] Hash mismatch at seq ${seq}\n`)
      process.exit(1)
    }
    expectedPrev = hash
    expectedSeq += 1
  }

  process.stdout.write(`[PASS] ${sorted.length.toLocaleString('en-US')} entries, chain intact (head: ${expectedPrev.slice(0, 16)}...)\n`)
}

main().catch((err) => {
  process.stderr.write(`[FAIL] ${err instanceof Error ? err.message : String(err)}\n`)
  process.exit(1)
})
