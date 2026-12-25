# PROGRESS.md — Shift Notes

## Current Release: `v1.1.0` (Verified)

### Completed & Verified (`./scripts/check_all.sh`)
- **28 OSINT & Threat-Intel Integrations** (`16` free zero-key feeds active out of the box + `12` optional keyed enterprise feeds & webhook alerting):
  - *Added in v1.1.0:* **Hudson Rock Cavalier** (infostealers), **CISA KEV** (active CVE exploit escalation), **Ransomware.live** (extortion leak-site monitor), **AlienVault OTX**, **abuse.ch URLhaus & ThreatFox**, **GreyNoise Community**, **RIPEstat BGP/ASN**, **Passive DNSBL** (Spamhaus/SpamCop/Barracuda), **VirusTotal v3**, **AbuseIPDB v2**, **Censys Search v2**, **SecurityTrails**, **LeakCheck**, **DeHashed** (redacted counts only), and **SSRF-guarded Slack/Discord/Teams/JSON Alert Webhooks**.
- **Secret Hygiene Scan:** Passed.
- **Flake8 Static Lint:** Passed (`src/`, `tests/`, `evals/`).
- **Pytest Suite:** `42/42` passed in `2.23s`.
- **AI & Security Eval Suite (`evals/run_evals.py`):**
  - Hybrid RAG `Recall@3`: `18/18` (`100.0%`, gate `>= 90%`)
  - OWASP LLM01 Prompt-Injection & Citation Faithfulness: `3/3`
  - Secret & Luhn-PII Extraction + Redaction: `4/4`
  - SSRF Boundary Enforcement: `6/6`
- **All 11 items in `features.json` flipped to `"passes": true`.**
