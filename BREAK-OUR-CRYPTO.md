# Break Our Crypto · Velopact Open Verification Challenge

Velopact encrypts PDFs and room metadata inside the sender's browser before upload. This open package holds the exact reference cryptography (`sign-crypto.ts`), hash-chain and Ed25519 seal logic (`sign-chain.ts`), audit verifier (`verify-audit.mjs`), offline verifier (`verify.html`), and deterministic test vectors (`vectors.json`).

**There is no cash bounty. We credit every valid report.** See `SECURITY.md` and `https://velopact.com/security/disclosure`.

## One-Screen Threat Model
- **Client device (trusted during signing):** generates 32-byte random `roomKey`, derives `docKey`, `metaKey`, `evidenceKey`, `readToken`, `statusToken` via `HKDF-SHA-256(roomKey, salt=roomId)`, encrypts blobs with `AES-256-GCM` + structured AAD (`vp-sign-v1|<roomId>|<kind>|<seq>`), places `k=<roomKey>` strictly in the URL `#` fragment.
- **Server (honest-but-curious / potentially compromised):** stores AES-256-GCM ciphertext blobs, event hash chain (`SHA-256`), and signs completion seals with Ed25519 (`velopact-seal-v1`). Server must NOT be able to decrypt PDFs or titles without `#k=`, nor forge a valid chain/seal undetectably.
- **Out of scope:** compromised client OS/browser, phishing links outside `velopact.com`, denial of service, or social engineering.

## What Counts as a Valid Finding
1. **Decryption without the `#k=` room key** (or recovering plaintext/key material from ciphertext, AAD, metadata sizes, or server tokens).
2. **Ed25519 completion seal forgery** passing `verifySeal()` without `SEAL_PRIVATE_KEY`.
3. **Audit log or event chain forgery** (altering, reordering, or dropping an event while still passing `verifyChain()` or `verify-audit.mjs`).
4. **Offline verifier bypass** (making `verify.html` or `verify-seal.mjs` report PASS on a modified PDF or mismatched hash/signature).

## Accepted Findings
| Date | Finding | Affected | Fixed in | Reporter |
|---|---|---|---|---|
| 2026-12-10 | Offline verifier `verify.html` reported `VERIFIED OFFLINE` without checking the Ed25519 completion seal or binding `record.finalSha256`/`chainHead`, and read `entry.jwk` instead of `entry.publicJwk`; `@velopact/sign@1.0.0` and `velopact-mcp@2.0.0` also read `key.jwk` instead of `key.publicJwk` and returned `sealValid=false` for genuine sealed documents. | `verify.html` (pre-W100a), `@velopact/sign@1.0.0`, `velopact-mcp@2.0.0` | `verify.html` (W100a), `@velopact/sign@1.0.1`, `velopact-mcp@2.0.1` | Independent audit (Audit 2.0) |

## Deterministic Test Room (Known Key for Experiments)
Run `npm test` in this directory to verify all reference vectors in `vectors.json`. Example open test room parameters for local experiments:
- `roomId`: `aaaaaaaaaaaaaaaaaaaaaa`
- `roomKey` (base64url, 32 zero bytes — TEST ONLY): `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`
- `docSha256` (empty PDF fixture): verify via `node verify-seal.mjs` or open `verify.html` directly from disk (`file://`) with zero network access.

Report findings to `security@velopact.com` or `https://velopact.com/security/disclosure`.
