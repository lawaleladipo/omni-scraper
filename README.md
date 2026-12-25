# Omni-Scraper (`v1.1.0`)

[![CI](https://github.com/lawaleladipo/omni-scraper/actions/workflows/ci.yml/badge.svg)](https://github.com/lawaleladipo/omni-scraper/actions)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)

**Omni-Scraper** is an OPSEC-disciplined **Leak Intelligence, Brand Protection & OSINT Platform** for **organizations, brands, and individuals**. Built as a hardened Modular Monolith with a **Web Command Console**, **versioned REST API (`/api/v1`)**, **live Server-Sent Events (`SSE`)**, **Hybrid RAG + OWASP LLM01-guarded AI Exposure Analyst**, and **fail-closed Tor `.onion` crawler**, it works out of the box with zero paid API keys while seamlessly enriching with HIBP v3, Intelligence X, Shodan, GitHub, and Gemini/OpenAI when configured.

---

## Core Capabilities

### Individuals (Self-Check & Personal Privacy)
- **Zero-Knowledge Password Breach Verification:** Browser-side WebCrypto SHA-1 hashing transmits **only the 5-character SHA-1 prefix** to HIBP Pwned Passwords (`Add-Padding: true`) — plaintext passwords never leave your device, touch logs, or hit storage.
- **Email, Infostealer & Footprint Correlation:** Fans out across **XposedOrNot** (free), **Hudson Rock Cavalier** (free RedLine/Lumma/Vidar infostealer logs), **HIBP v3**, **Intelligence X**, **LeakCheck**, **DeHashed** (redacted), Omni-Scraper's local dark-web/paste crawl index, **Gravatar**, and domain SPF/DMARC posture.
- **100% Offline E.164 Phone Intelligence:** Country, original carrier, timezone, and Mobile vs. VoIP classification with zero outbound leakage.
- **Username Digital Footprint Discovery:** Bounded async checks across 11 developer/social platforms with explicit unverified-lead labeling.

### Organizations & Brands
- **Bulk Staff Email Breach Auditing:** Upload CSV or paste staff rosters to identify exposed employees, top breach sources, and prioritized reset lists — protected by **DNS TXT Domain Ownership Verification** (`omni-scraper-verify=<token>`).
- **Domain & External Attack Surface OSINT:** Deterministic **SPF/DMARC/DKIM/CAA/MTA-STS Grader (A–F)**, **RDAP** registration age, **Certificate Transparency (`crt.sh`)** staging/admin subdomain discovery, **Wayback Machine CDX** sensitive archive hunting, passive **`urlscan.io`**, HTTP security headers + `security.txt`, and optional **GitHub Public Code Leak Search**.
- **Brand Impersonation & Typosquatting Radar:** Generates homoglyphs, typos, TLD swaps, and phishing combosquatting domains (`brand-login`, `brand-verify`, `brand-support`) and probes live DNS `A` + `MX` records to detect **phishing-ready lookalikes**.
- **External IP, CVE & Multi-Feed Threat Intelligence (28 Integrations):** Free **Shodan InternetDB** + automatic **CISA KEV** actively exploited CVE escalation, **Ransomware.live** leak-site monitoring, **AlienVault OTX**, **abuse.ch URLhaus & ThreatFox**, **GreyNoise Community**, **RIPEstat BGP/ASN**, **Spamhaus/SpamCop/Barracuda DNSBL**, plus optional **VirusTotal v3**, **AbuseIPDB v2**, **Censys v2**, **SecurityTrails**, and **Slack / Discord / Teams / JSON Alert Webhooks**.

### Forensic & Dark-Web Intelligence
- **22+ Cloud/Dev Secret & Luhn-Validated PII Scanner:** AWS (`AKIA`), GCP (`AIza`), GitHub (`ghp_`/`github_pat_`), GitLab (`glpat-`), Stripe (`sk_live_`), Slack, OpenAI, Anthropic, SendGrid, npm, PyPI, PEM Private Keys, JWTs, DB URIs, `email:password` combos, Luhn-verified payment cards, SSNs, labeled NIN/BVN IDs, phones, emails, IBANs, and crypto wallets — all masked by default.
- **Pure-Python Document & Image Metadata Forensics:** Computes `MD5`/`SHA1`/`SHA256` and extracts PDF `/Info`/XMP, DOCX/XLSX/PPTX `docProps`, JPEG EXIF/GPS alerts, and PNG text chunks with embedded leak scanning.
- **Fail-Closed Tor `.onion` Crawler:** Enforces `socks5h://` remote DNS resolution, async-locked `Signal.NEWNYM` rotation, `5 MB` response cap, SHA-256 mirror dedup, and automatic local leak indexing.
- **Hybrid RAG & Grounded AI Exposure Analyst:** Combines SQLite FTS5 **BM25** + **semantic cosine vectors** -> **Reciprocal Rank Fusion (RRF)** -> **Reranker**, wraps untrusted OSINT evidence in **OWASP LLM01** delimiters, post-validates every citation in code, and routes by complexity (with full offline deterministic synthesis fallback).

---

## Quick Start

### 1. Local Python (Web Console + API v1 + CLI)

```bash
git clone https://github.com/lawaleladipo/omni-scraper.git
cd omni-scraper
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -e .
cp .env.example .env

# Launch Web Command Console & REST API v1 on http://127.0.0.1:8000
.venv/bin/omni-scraper serve
```

### 2. Hardened Docker Stack

```bash
cp .env.example .env
docker compose up --build -d

# Optional: include isolated Tor SOCKS5h sidecar for .onion crawling
docker compose --profile tor up --build -d
```

### 3. CLI Usage Examples

```bash
# Zero-knowledge k-anonymity password check (hidden prompt)
omni-scraper check-password

# Multi-source email breach check
omni-scraper email-leak security@example.com --redact

# Bulk staff email breach audit from CSV
omni-scraper staff-audit staff_emails.csv --redact

# Full organization domain & email-security OSINT
omni-scraper domain-osint example.com

# Brand typosquatting & phishing MX radar
omni-scraper brand-radar example.com --max-candidates 40

# External IP & CVE exposure (Shodan InternetDB free + RDAP + PTR)
omni-scraper ip-osint 1.1.1.1

# 100% offline phone intelligence
omni-scraper phone-intel +2348012345678

# Secret & Luhn-validated PII file scan + document EXIF metadata forensics
omni-scraper pii-scan suspicious_paste.txt --redact
omni-scraper file-meta quarterly_report.docx

# Multi-feed threat intelligence & infostealer lookup (IP, domain, email, SHA-256, username)
omni-scraper threat-intel 1.1.1.1
omni-scraper cisa-kev CVE-2024-3400 CVE-2021-44228
omni-scraper feeds-status

# Fail-closed Tor .onion dark-web crawl
omni-scraper crawl http://examplehiddenservice.onion --max-depth 2 --max-pages 25 --redact
```

---

## Verification, Tests & AI Evals

```bash
./scripts/check_all.sh
```

See [docs/architecture.md](docs/architecture.md), [docs/osint-capabilities.md](docs/osint-capabilities.md), and [docs/testing-and-evals.md](docs/testing-and-evals.md) for deep technical documentation.

## Mandatory OPSEC & Legal Boundaries

- **Authorized Defensive Scope Only:** Use strictly for authorized breach checks, organization attack-surface monitoring, brand protection, and individual self-checks in compliance with applicable laws (CFAA, GDPR, NDPA, Computer Misuse Act).
- **VM Isolation:** For sensitive `.onion` research, run inside an isolated container or VM (e.g., Whonix or Tails).

## Author & License

Built by **Olawale Oladipo** ([GitHub](https://github.com/lawaleladipo) · [Medium](https://medium.com/@lawaleladipo) · [LinkedIn](https://www.linkedin.com/in/olawale-oladipo-cybersecurity/)).  
Released under the [MIT License](LICENSE).
