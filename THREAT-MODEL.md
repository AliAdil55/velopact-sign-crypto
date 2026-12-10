# Threat Model Summary

- **Protects against:** Server database read/exfiltration exposing contract text, signer names, or titles; silent post-signing modification of the PDF (detected by SHA-256 + Ed25519 seal verification).
- **Does NOT protect against:** A compromised sender/signer browser or OS; sharing the full `#k=` link over an untrusted channel without an access code; legal requirements demanding a notarized or EU Qualified Electronic Signature (QES).
- Full 16-threat analysis: https://velopact.com/security/signing
