# Testing, AI Evals & Preflight Verification Guide

## Single Verification Command

```bash
./scripts/check_all.sh
```

`check_all.sh` runs four mandatory gates:
1. **Secret Hygiene Scan:** Verifies zero real API keys/tokens exist in git-tracked files.
2. **Static Lint (`flake8`):** Checks `src/`, `tests/`, and `evals/`.
3. **Pytest Suite:**
   - All 17 v0.4.0 legacy unit tests (Tor fail-closed OPSEC, `socks5h`, mirror dedup, CLI compatibility, IntelX, Shodan).
   - Security & Resilience tests (SSRF blocking, scrypt auth, token revocation, single-flight cache coalescing, Token-Bucket 429, Circuit Breaker transitions, SQLite cursor pagination).
   - OSINT module tests (k-anonymity SHA-1 prefix isolation, Luhn card precision, offline E.164 phone intel, Brand Radar permutations, pure-Python DOCX/PNG/PDF metadata extraction, email security A–F grading).
   - API v1, SSE streaming, Idempotency-Key replay, DNS TXT domain verification gate, and **Preflight Launch Gate** (all Security Headers, `/api/health`, `/api/v1/metrics`, `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/privacy`, `/terms`, `/favicon.svg`, `/manifest.webmanifest`, custom `404`).
4. **AI & Security Eval Runner (`evals/run_evals.py`):**
   - **Hybrid RAG `Recall@3 >= 0.90`** across 14 labeled security remediation queries.
   - **OWASP LLM01 Prompt-Injection Resistance & Citation Faithfulness:** Ensures injected instructions inside scraped OSINT banners cannot suppress `risk_score` or inject fabricated citations/URLs.
   - **PII/Secret Extraction & Redaction Precision:** Confirms Luhn checksum filtering and zero raw secret leaks in redacted output.
   - **SSRF Boundary Enforcement:** Verifies loopback, RFC1918, cloud metadata (`169.254.169.254`, `metadata.google.internal`), and `file://` rejection.
