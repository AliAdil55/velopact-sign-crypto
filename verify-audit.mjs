#!/usr/bin/env node
/**
 * open/velopact-sign-crypto/verify-audit.mjs (W71 + W102)
 * Standalone verifier for:
 *   1. Workspace audit log JSON exports (offline):
 *        node verify-audit.mjs <audit-export.json>
 *   2. Public seal transparency log (chain + Ed25519 day root signatures + optional mirror diff):
 *        node verify-audit.mjs --log https://velopact.com [--since 2026-01-01] [--mirror ./log]
 *
 * Zero external dependencies (Node 20+ WebCrypto).
 */
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'

const te = new TextEncoder()

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', te.encode(str))
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
}

function unb64u(s) {
  const p = String(s).replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(p + '='.repeat((4 - (p.length % 4)) % 4))
  return Uint8Array.from(bin, (c) => c.charCodeAt(0))
}

function logDayMessage(d) {
  return [
    'velopact-log-day-v1',
    `day:${d.day}`,
    `count:${d.count}`,
    `root:${d.root}`,
    `prev:${d.prevRoot}`,
  ].join('\n')
}

function resolveKeyJwk(doc, kid) {
  if (!doc || !Array.isArray(doc.keys)) return null
  const match = doc.keys.find((k) => k && k.kid === kid)
  return match ? (match.publicJwk ?? match.jwk ?? null) : null
}

async function verifyPublicLog(baseUrl, since, mirrorDir) {
  const base = baseUrl.replace(/\/+$/, '')
  const daysUrl = `${base}/api/log/v1/days?since=${encodeURIComponent(since)}`
  const keysUrl = `${base}/.well-known/velopact-seal.json`

  const [daysRes, keysRes] = await Promise.all([fetch(daysUrl), fetch(keysUrl)])
  if (!daysRes.ok) {
    process.stderr.write(`[FAIL] GET ${daysUrl} returned HTTP ${daysRes.status}\n`)
    process.exit(1)
  }
  const daysPayload = await daysRes.json()
  const days = Array.isArray(daysPayload.days) ? daysPayload.days : null
  if (!days) {
    process.stderr.write('[FAIL] /api/log/v1/days response did not include a days array.\n')
    process.exit(1)
  }

  let keysDoc = null
  if (keysRes.ok) {
    keysDoc = await keysRes.json().catch(() => null)
  }

  let signedVerified = 0
  let prevRoot = null
  for (let i = 0; i < days.length; i += 1) {
    const d = days[i]
    if (!/^\d{4}-\d{2}-\d{2}$/.test(d.day) || !/^[0-9a-f]{64}$/.test(d.root) || !/^[0-9a-f]{64}$/.test(d.prevRoot)) {
      process.stderr.write(`[FAIL] Malformed day entry at index ${i} (${d.day})\n`)
      process.exit(1)
    }
    if (prevRoot !== null && d.prevRoot !== prevRoot) {
      process.stderr.write(`[FAIL] prevRoot chain break at ${d.day}: expected ${prevRoot}, got ${d.prevRoot}\n`)
      process.exit(1)
    }
    if (d.signature && d.kid) {
      const jwk = resolveKeyJwk(keysDoc, d.kid)
      if (!jwk) {
        process.stderr.write(`[FAIL] Public key "${d.kid}" for day ${d.day} not found in ${keysUrl}\n`)
        process.exit(1)
      }
      const pub = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify'])
      const msg = logDayMessage({ day: d.day, count: Number(d.count), root: d.root, prevRoot: d.prevRoot })
      const ok = await crypto.subtle.verify({ name: 'Ed25519' }, pub, unb64u(d.signature), te.encode(msg))
      if (!ok) {
        process.stderr.write(`[FAIL] Ed25519 signature invalid for day ${d.day} (kid: ${d.kid})\n`)
        process.exit(1)
      }
      signedVerified += 1
    }
    prevRoot = d.root
  }

  if (mirrorDir) {
    const mirrorPath = path.resolve(mirrorDir, 'days.json')
    if (existsSync(mirrorPath)) {
      const mirrored = JSON.parse(readFileSync(mirrorPath, 'utf8'))
      const mirrorList = Array.isArray(mirrored.days) ? mirrored.days : Array.isArray(mirrored) ? mirrored : []
      const liveByDay = new Map(days.map((d) => [d.day, d]))
      for (const m of mirrorList) {
        const live = liveByDay.get(m.day)
        if (!live) continue
        if (live.root !== m.root || Number(live.count) !== Number(m.count) || live.prevRoot !== m.prevRoot) {
          process.stderr.write(
            `[FAIL] Divergence detected between live log and mirror for ${m.day}: live=${live.root} mirror=${m.root}\n`,
          )
          process.exit(1)
        }
      }
    }
  }

  if (days.length === 0) {
    process.stdout.write(`[PASS] 0 closed days in public log (${base})\n`)
    return
  }
  const latest = days[days.length - 1]
  process.stdout.write(
    `[PASS] ${days.length} days verified (${signedVerified} Ed25519 signed), chain intact (latest: ${latest.day}, root: ${latest.root.slice(0, 16)}...)\n`,
  )
}

function eventHash(e) {
  return sha256Hex(`${e.prevHash}\n${e.seq}\n${e.action}\n${e.actorAccountId}\n${e.at}\n${e.data}`)
}

async function verifyWorkspaceAuditFile(filePath) {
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

async function main() {
  const args = process.argv.slice(2)
  if (args.length === 0) {
    process.stderr.write(
      'Usage:\n  node verify-audit.mjs <audit-export.json>\n  node verify-audit.mjs --log <https://velopact.com> [--since YYYY-MM-DD] [--mirror ./log]\n',
    )
    process.exit(2)
  }

  const logIdx = args.indexOf('--log')
  if (logIdx !== -1) {
    const baseUrl = args[logIdx + 1]
    if (!baseUrl) {
      process.stderr.write('[FAIL] Missing URL after --log\n')
      process.exit(2)
    }
    const sinceIdx = args.indexOf('--since')
    const since = sinceIdx !== -1 && args[sinceIdx + 1] ? args[sinceIdx + 1] : '2026-01-01'
    const mirrorIdx = args.indexOf('--mirror')
    const mirrorDir = mirrorIdx !== -1 && args[mirrorIdx + 1] ? args[mirrorIdx + 1] : null
    await verifyPublicLog(baseUrl, since, mirrorDir)
    return
  }

  await verifyWorkspaceAuditFile(args[0])
}

main().catch((err) => {
  process.stderr.write(`[FAIL] ${err instanceof Error ? err.message : String(err)}\n`)
  process.exit(1)
})
