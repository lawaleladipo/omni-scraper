# Changelog

## v1.1.0 (Dec 2026)
- **12 Additional OSINT & Threat-Intelligence Feeds (28 Total Integrations):**
  - *Free Zero-Key Feeds:* **Hudson Rock Cavalier** (infostealer malware exposure), **CISA KEV** (automatic actively exploited CVE escalation), **Ransomware.live** (extortion leak-site monitoring), **AlienVault OTX**, **abuse.ch URLhaus & ThreatFox**, **GreyNoise Community**, **RIPEstat BGP/ASN**, and **Passive DNSBL** (Spamhaus ZEN, SpamCop, Barracuda).
  - *Optional Enterprise Keyed Integrations:* **VirusTotal v3**, **AbuseIPDB v2**, **Censys Search v2**, **SecurityTrails**, **LeakCheck**, and **DeHashed** (redacted counts only).
- **SSRF-Safe Outbound Alert Webhooks:** Automated high-risk exposure alerts to **Slack (Block Kit)**, **Discord (Embeds)**, **Microsoft Teams (MessageCard)**, and **Generic JSON SIEM Webhooks** (`OMNI_WEBHOOK_URL`), plus `POST /api/v1/webhooks/test`.
- **New Endpoints, UI Hub & CLI:** Added `Threat Feeds & IOC Hub` tab in the Web Console, `POST /api/v1/tools/threat-feeds`, `POST /api/v1/tools/cisa-kev`, `GET /api/v1/feeds/status`, `scan_type="threat_intel"`, CLI `threat-intel` / `cisa-kev` / `feeds-status`, and 4 new Hybrid RAG playbooks (18/18 Recall@3 evals).

## v1.0.0 (Dec 2026)
- **Unified Leak Intelligence & OSINT Platform:** Full Web Command Console, versioned REST API (`/api/v1`), live Server-Sent Events (`SSE`), and upgraded CLI.
- **Individual & Org Breach Checking:** Zero-knowledge k-anonymity HIBP Pwned Passwords (with browser-side WebCrypto SHA-1), multi-source email & bulk staff email leak audits (XposedOrNot, HIBP v3, Intelligence X, local crawled leak index, Gravatar) gated by DNS TXT domain ownership verification.
- **Attack Surface & Brand Protection:** DNS/SPF/DMARC/DKIM/CAA A–F grader, RDAP, Certificate Transparency (`crt.sh`), Wayback CDX, passive `urlscan.io`, HTTP security headers, Brand Typosquatting & MX Phishing Radar, and free Shodan InternetDB + CVE correlation.
- **Expanded PII, Secret & File Forensics:** 22+ cloud/dev secret detectors, Luhn-validated payment cards, SSN/NIN/BVN redaction, 100% offline E.164 phone intelligence, username footprint discovery, and pure-Python PDF/DOCX/JPEG-EXIF/PNG metadata forensics.
- **System Design & AI Architecture:** Single-flight LRU+TTL+jitter cache, Token-Bucket HTTP 429 rate limiter, per-provider Circuit Breakers, SQLite WAL with leftmost-prefix indexes & keyset cursor pagination, AsyncJobQueue + DLQ, Four Golden Signals telemetry, Hybrid RAG (FTS5 BM25 + semantic cosine -> RRF -> rerank), OWASP LLM01 prompt-injection defense, complexity-routed grounded AI analyst, and automated eval suite.
- **Hardened Docker Stack:** Multi-stage non-root `Dockerfile`, read-only rootfs, `cap_drop: ALL`, localhost port binding, `tmpfs`, graceful `SIGTERM` drain, and optional Tor sidecar.

## v0.4.0 (Nov 2026)
- Fail-closed Tor `socks5h://` OPSEC, async-locked `Signal.NEWNYM`, inline secret leak extractor, stream caps, SHA-256 mirror dedup, and CI suite.

## v0.3.0 (Oct 2025)
- Merged PDF toolkit with async crawler, Intelligence X, and Shodan modules.

## v0.2.0 (Sep 2025)
- Initial async setup.
