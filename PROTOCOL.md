# Velopact Encrypted Signing Protocol (v1)

## 1. Constants & Bounds
- `CHUNK_BYTES = 524,288` (512 KiB)
- `MAX_DOC_BYTES = 10,485,760` (10 MiB)
- `MAX_SIGNERS = 5`
- Room ID: 22 base64url characters; Signer ID: 8 characters; Keys/tokens: 43 base64url characters (32 random bytes).

## 2. Zero-Knowledge Link Structure
```
Signer:      https://velopact.com/s/<roomId>#k=<roomKey>&s=<signerId>.<signerToken>
Manage:      https://velopact.com/s/<roomId>#k=<roomKey>&m=<manageToken>
Read-only:   https://velopact.com/s/<roomId>#k=<roomKey>
Access code: #kw=<wrappedKey> replaces #k=<roomKey> (code unwrapped via PBKDF2-SHA-256)
```
Browsers never send URL `#fragment` values in HTTP requests, so the server never receives `roomKey`.

## 3. Key Derivation & Encryption
- Subkeys (`docKey`, `metaKey`, `evidenceKey`) and API bearer tokens (`readToken`, `statusToken`) are derived from `roomKey` via HKDF-SHA-256 with domain-separated info strings.
- Servers store only SHA-256 hashes of bearer tokens, never plaintext tokens.
- Document PDFs, metadata, and signer evidence are encrypted in the browser using **AES-256-GCM** with bound AAD (`roomId`, `kind`, version/index) before chunked upload.

## 4. Event Hash Chain & Ed25519 Completion Seal
- Every room event is linked in a SHA-256 hash chain (`sign-chain.ts`).
- On completion, the server computes an **Ed25519** signature over the canonical completion payload (`roomId`, `finalSha256`, `completedAt`, `signerCount`, `chainHead`).
- Anyone can verify a signed PDF offline using `node verify-seal.mjs <file.pdf> --offline <record.json> --keys <velopact-seal.json>`.
