# AGENTS.md — `velopact-sign-crypto`

## Build & Verify
- Run crypto & vector tests: `node --test test/sign-crypto.test.mjs test/verify-html.test.mjs`
- Verify a signed PDF offline: `node verify-seal.mjs <file.pdf>` or open `verify.html` in any offline browser.

## Reference Vectors
- Positive vectors: `vectors.json`
- Negative tamper vectors (must all fail verification): `vectors-negative.json`
- Seal public key JWK format: `publicJwk` (with fallback `jwk`), Ed25519 over canonical seal payload.

## Hard Boundaries
- Keep zero external runtime dependencies in `verify-seal.mjs`, `verify-audit.mjs`, and `verify.html`.
- Never weaken AAD binding (`roomId|kind|index|...`), HKDF labels, or Ed25519 signature checks.
