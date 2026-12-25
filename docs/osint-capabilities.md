# Omni-Scraper v1.0 — OSINT & Leak Intelligence Capabilities

## 1. For Individuals (Self-Check & Personal OPSEC)
- **Zero-Knowledge Password Breach Verification:** Browser-side WebCrypto SHA-1 hashing sends ONLY the 5-character SHA-1 prefix to HIBP Pwned Passwords (`Add-Padding: true`), plus offline entropy/pattern strength grading.
- **Email Breach & Dark-Web Paste Correlation:** Fans out across XposedOrNot (free), HIBP v3 (optional key), Intelligence X (optional key), Omni-Scraper's local crawled paste/dark-web index, Gravatar footprint, and email domain SPF/DMARC posture.
- **100% Offline E.164 Phone Intelligence:** Validates and classifies international/regional phone numbers (country, original carrier, timezone, Mobile vs. VoIP detection) with zero outbound leakage.
- **Username Digital Footprint Discovery:** Checks 11 public developer/community/social platforms concurrently with explicit `"unverified lead"` attribution warnings.

## 2. For Organizations (Staff Credential Leaks & External Attack Surface)
- **Bulk Staff Email Breach Auditing:** Upload CSV or paste corporate staff emails (up to 250 per batch) to identify compromised accounts, top breach sources, and prioritized forced-password-reset lists — guarded by **DNS TXT Domain Ownership Verification** (`omni-scraper-verify=<token>`).
- **Domain & Email Security Grader (A–F):** Inspects `A`/`AAAA`/`MX`/`NS`/`TXT`/`CAA`/`SOA`/`_dmarc`/`_mta-sts` + common DKIM selectors to catch missing DMARC, `p=none`, or dangerous SPF `+all` misconfigurations.
- **Certificate Transparency (`crt.sh`) Attack-Surface Recon:** Discovers subdomains, wildcard certs, CA issuers, and exposed staging/dev/admin/VPN/Jenkins/Grafana hosts.
- **Historical & Passive Web Intel:** Queries **Wayback Machine CDX** for archived sensitive paths (`.env`, `.git`, `.sql`, `swagger`, `actuator`), read-only **`urlscan.io`**, HTTP security headers & `/.well-known/security.txt`, and optional **GitHub Public Code Leak Search**.
- **External Infrastructure & CVE Correlation:** Queries free **Shodan InternetDB** (+ full Shodan API if keyed), IP RDAP/ASN, and Reverse PTR to highlight known CVEs and dangerous exposed ports (`22`, `23`, `445`, `1433`, `2375`, `3306`, `3389`, `5432`, `6379`, `9200`, `27017`).

## 3. For Brands (Impersonation & Phishing Defense)
- **Brand Typosquatting & Lookalike Radar:** Generates homoglyphs, character omissions, transpositions, repetitions, TLD swaps, and phishing combosquatting variants (`brand-login`, `brand-verify`, `brand-support`, `brand-pay`), probing live DNS `A` and `MX` records to flag **phishing-ready mail-capable lookalike domains**.

## 4. For SOC & Forensic Analysts
- **22+ Cloud/Dev Secret & Luhn-Validated PII Scanner:** Detects AWS, GCP, GitHub, GitLab, Stripe, Slack, OpenAI, Anthropic, SendGrid, npm, PyPI, PEM private keys, JWTs, DB connection URIs, `email:password` combos, Luhn-valid payment cards, SSNs, labeled NIN/BVN IDs, phones, emails, IBANs, and crypto wallets with default redaction.
- **Pure-Python File Metadata & Embedded Leak Forensics:** Computes `MD5`/`SHA1`/`SHA256` and extracts PDF `/Info` + XMP, DOCX/XLSX/PPTX `docProps`, JPEG EXIF/GPS alerts, and PNG text chunks without requiring external binaries.
- **Fail-Closed Tor `.onion` Crawler:** Preserves v0.4.0 `socks5h://` DNS-leak-proof crawling, async-locked `Signal.NEWNYM`, `5 MB` cap, SHA-256 mirror dedup, and automatically indexes discovered leaks into SQLite for instant breach lookup correlation.
- **Continuous Watchlists & Exportable Reports:** Monitor domains, brands, emails, IPs, and usernames over time and export executive reports in Markdown, CSV, or JSON.

## 5. Extended Threat Intelligence Feeds & Alerting Integrations (v1.1 — 28 Total)

### Zero-Key Free Feeds (Active Automatically)
- **Hudson Rock Cavalier:** Detects RedLine / Lumma / Vidar / Raccoon infostealer malware compromises for emails, domains, and usernames.
- **CISA KEV Catalog:** Automatically cross-references Shodan CVEs against CISA Known Exploited Vulnerabilities (escalating actively exploited / ransomware CVEs to `critical`).
- **Ransomware.live:** Monitors ransomware extortion leak-site listings for organization and brand names.
- **AlienVault OTX:** Returns threat pulse counts, adversary tags, and malware indicators for IPs, domains, and SHA-256 hashes.
- **abuse.ch URLhaus & ThreatFox:** Detects active malware distribution hosts, payloads, and botnet/C2 IOCs.
- **GreyNoise Community:** Distinguishes benign internet scanners (`riot`) from opportunistic mass-scanning (`noise`) and malicious IPs.
- **RIPEstat BGP/ASN & Passive DNSBL:** Authoritative BGP prefix/ASN lookups plus Spamhaus ZEN, SpamCop, and Barracuda blacklist checks.

### Optional Enterprise API-Key & Alerting Integrations (`.env`)
- **VirusTotal v3 (`VIRUSTOTAL_API_KEY`):** Multi-engine IP, domain, and SHA-256 file verdicts.
- **AbuseIPDB v2 (`ABUSEIPDB_API_KEY`):** Crowdsourced IP abuse confidence scores, report counts, and Tor exit flags.
- **Censys Search v2 (`CENSYS_API_ID`, `CENSYS_API_SECRET`):** Independent external service/TLS host inventory.
- **SecurityTrails (`SECURITYTRAILS_API_KEY`):** Passive DNS and extended subdomain inventory.
- **LeakCheck (`LEAKCHECK_API_KEY`) & DeHashed (`DEHASHED_EMAIL`, `DEHASHED_API_KEY`):** Extended breach correlation (strictly redacted — never returns raw plaintext passwords).
- **Alert Webhooks (`OMNI_WEBHOOK_URL`):** SSRF-guarded Slack Block Kit, Discord Embed, Microsoft Teams MessageCard, and generic JSON SIEM alerts triggered automatically on high-risk scans (`risk_score >= OMNI_WEBHOOK_MIN_RISK_SCORE`).
