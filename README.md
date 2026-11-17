# Omni-Scraper (`v0.4.0`)

[![CI](https://github.com/lawaleladipo/omni-scraper/actions/workflows/ci.yml/badge.svg)](https://github.com/lawaleladipo/omni-scraper/actions)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)

**Omni-Scraper** is an OPSEC-disciplined, asynchronous Python OSINT and leak-hunting CLI built for Threat Intelligence and Security Operations teams. It combines **DNS-leak-safe Tor `.onion` crawling**, **inline credential & secret leak detection**, **Intelligence X breach lookups**, and **Shodan internet-exposure correlation** in a single reproducible workflow.

---

## Why Omni-Scraper Exists

Most open-source dark-web scrapers fail operational security in three predictable ways:
1. **Local DNS Leaks:** Routing over `socks5://` instead of `socks5h://` resolves target hostnames on your local ISP resolver before entering Tor.
2. **Unbounded Crawl Loops:** Spawning unrestricted async tasks against fragile `.onion` services causes accidental DoS, circuit drops, or memory exhaustion on binary files.
3. **Fail-Open Fallbacks:** Silently falling back to direct clearnet sockets when Tor isn't running.

Omni-Scraper enforces **fail-closed `socks5h://` proxying**, **serialized `Signal.NEWNYM` circuit rotation**, **bounded worker queues + response byte caps**, **SHA-256 mirror deduplication**, and **optional PII/secret masking (`--redact`)**.

---

## Architecture

```text
+--------------------+     socks5h://127.0.0.1:9050     +-----------------------------+
|  Analyst CLI Call  | -------------------------------> | TorManager (Remote DNS +    |
|  (crawl / scrape)  |     ControlPort 9051 (NEWNYM)    | Async-Locked Stem Renewal)  |
+---------+----------+                                  +--------------+--------------+
          |                                                            |
          |                                     Tor Unreachable        |  Healthy Tunnel
          |                                   +------------------------+
          |                                   v                        v
          |                     +--------------------------+  +-----------------------+
          |                     | Fail-Closed OPSEC Stop   |  | Bounded Async Workers |
          |                     | (Zero Clearnet Fallback) |  | + 5 MB Stream Cap     |
          |                     +--------------------------+  | + SHA-256 Mirror Dedup|
          |                                                   +-----------+-----------+
          |                                                               |
          +----------------------------+----------------------------------+
                                       | Extracted Emails + Secret/Leak Indicators
                                       v
                     +-----------------------------------------+
                     | Enrichment & Correlation                |
                     | - Inline Secret Scanner (AWS/GH/JWT/Key)|
                     | - Intelligence X Breach API (429 Backoff|
                     | - Shodan Host & Port/CVE Correlation    |
                     +--------------------+--------------------+
                                          |
                                          v
                     +-----------------------------------------+
                     | Rotating Audit Logs + JSON / CSV Export |
                     +-----------------------------------------+
```

---

## Key Capabilities

- **Fail-Closed Tor Tunneling (`TorManager`):** Verifies `127.0.0.1:9050` reachability upfront, enforces `socks5h://` remote DNS resolution, and serializes `Signal.NEWNYM` circuit renewals across async workers with cooldown awareness.
- **Inline Credential & Secret Leak Scanner (`extract_leaks`):** Automatically flags exposed AWS Access Keys (`AKIA`/`ASIA`), GitHub PATs (`ghp_`/`gho_`), Slack tokens & webhooks, PEM private key headers, JWTs, and `email:password` combo lines—with `--redact` masking for safe ticket/report sharing.
- **Bounded Async Crawler (`AsyncWebCrawler`):** Configurable `--concurrency` (default `4`), `--max-depth` (`3`), `--max-pages` (`100`), polite per-request throttling (`2.0s`), `Content-Type` allowlisting, `5 MB` streaming byte cap, and SHA-256 content-hash deduplication.
- **Intelligence X & Shodan Correlation:** Exponential backoff on HTTP `429` rate limits (`BreachChecker`) plus host/CVE exposure lookups (`ShodanLookup`).

---

## Mandatory OPSEC & Legal Boundaries

- **Authorized Defensive Scope Only:** Use strictly for authorized threat intelligence, brand/credential leak monitoring, and defensive security research in compliance with applicable laws (CFAA, GDPR, Computer Misuse Act).
- **VM Isolation:** A Python script is not a hypervisor boundary. For sensitive dark-web research, run inside an isolated VM (e.g., **Whonix** or **Tails**), never directly on a host holding production credentials.

---

## Quick Start

```bash
git clone https://github.com/lawaleladipo/omni-scraper.git
cd omni-scraper
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -e .
cp .env.example .env
```

### Usage Examples

```bash
# 1. Crawl an .onion hidden service over Tor with PII/secret masking enabled
omni-scraper crawl http://examplehiddenservice.onion --max-depth 2 --max-pages 25 --redact

# 2. Crawl an authorized clearnet domain directly (same-origin scoped)
omni-scraper crawl https://example.com --no-tor --max-depth 1 --redact

# 3. Scrape a single paste/page and export findings as JSON
omni-scraper scrape https://example.com --no-tor --redact --format json

# 4. Check Intelligence X for credential leak records
omni-scraper breach-check security@example.com --redact

# 5. Correlate exposed services & CVEs on Shodan
omni-scraper shodan-search "org:\"Example Corp\" port:443" --limit 10
omni-scraper shodan-host 93.184.216.34
```

---

## Running Tests & Linter

```bash
.venv/bin/pytest -q
.venv/bin/flake8 src/ tests/
```

## Author & License

Built by **Olawale Oladipo** ([GitHub](https://github.com/lawaleladipo) · [Medium](https://medium.com/@lawaleladipo) · [LinkedIn](https://www.linkedin.com/in/olawale-oladipo-cybersecurity/)).  
Released under the [MIT License](LICENSE).
