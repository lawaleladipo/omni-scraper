# Security Policy

## Reporting Vulnerabilities
Report security issues privately to `lawaleladipo@gmail.com`.

## Built-In Security & Privacy Controls
- **Zero-Knowledge Password Checks:** Plaintext passwords are never logged, stored, or sent upstream; k-anonymity transmits strictly a 5-character SHA-1 prefix with `Add-Padding: true`.
- **SSRF Guard:** Blocks RFC1918 private networks, loopback, link-local cloud metadata (`169.254.169.254`, `metadata.google.internal`), non-HTTP(S) schemes, and **re-validates every HTTP 301/302 redirect hop** (never blindly follows redirects).
- **Per-Browser Session Isolation:** Anonymous visitors receive HMAC-signed `HttpOnly; SameSite=Lax` isolated workspace cookies (`omni_ws`) preventing cross-user scan/watchlist data bleed.
- **Anti-Abuse & DoS Controls:** Cloudflare Turnstile server-side `siteverify` (action + hostname allowlist), Token-Bucket HTTP `429` rate limiting, per-account login brute-force lockout + constant-time unknown-email defense, hard HTTP `413` body-size caps (`512 KB` JSON / `12 MB` uploads), and strict auth gates on `darkweb_crawl`, `webhooks/test`, `/api/v1/audit-logs`, and production `/api/v1/metrics`.
- **Fail-Closed Tor OPSEC:** `.onion` traffic enforces `socks5h://` remote DNS resolution with zero clearnet fallback.
- **Authorized Scope Gate:** Bulk organization staff audits require DNS TXT domain ownership verification.
- **OWASP LLM01 Prompt-Injection Defense:** Untrusted OSINT content is sanitized, delimited in `<untrusted_osint_evidence>`, and post-validated in Python code against fabricated citations and risk-score suppression.
- **Container Hardening:** Multi-stage non-root image, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, `127.0.0.1` port binding, and automatic log secret scrubbing.
