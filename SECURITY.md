# Security Policy & Vulnerability Disclosure

Canonical policy: https://velopact.com/security/disclosure
Contact: security@velopact.com
RFC 9116 metadata: https://velopact.com/.well-known/security.txt

There is no cash bounty. We credit every valid report.

## Scope
- https://velopact.com web application, signing rooms, API endpoints, and MCP servers
- Open packages: velopact-sign-crypto, velopact-mcp, velopact-skills, and @velopact/sign

## Allowed Testing
- Test only against signing rooms, accounts, templates, and API keys that you created yourself.
- Review open cryptography code, test vectors, and build manifests offline.

## Prohibited Testing
- Accessing, modifying, or deleting another user’s signing rooms, accounts, or data.
- Denial-of-service floods, automated scanners that degrade availability, or social engineering/phishing against users or the founder.

## Good-Faith Safe Harbor
If you conduct security research in good faith within the scope and rules above, report findings promptly before public disclosure, and avoid accessing other users’ data, Velopact will not pursue legal action against you for your research.

## How to Report
Submit a report via https://velopact.com/security/disclosure (POST /api/security/disclosure) or email security@velopact.com with report type, reproduction steps, impact, and contact details. Strip any #k= room decryption keys before sharing URLs.
