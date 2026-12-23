# Threat Model Summary

- **Protects against:** Server database read/exfiltration exposing contract text, signer names, or titles; silent post-signing modification of the PDF (detected by SHA-256 + Ed25519 seal verification).
- **Does NOT protect against:** A compromised sender/signer browser or OS; sharing the full `#k=` link over an untrusted channel without an access code; legal requirements demanding a notarized or EU Qualified Electronic Signature (QES).
- **Embedded public forms (`?embed=1`):** Individual `/s/*` signing rooms always enforce `frame-ancestors 'none'`. Public forms (`/f/:id`) allow framing only for owner-allowlisted HTTPS origins via CSP `frame-ancestors`, display a non-removable `You are signing on velopact.com` banner with a pop-out link, ignore all inbound `postMessage` payloads, and emit only height and a data-free `velopact:completed` signal. Because the embedding host serves the `#k=` form template fragment, only public reusable forms (never confidential 1:1 rooms) should be framed.
- Full 16-threat analysis: https://velopact.com/security/signing
