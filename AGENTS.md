# AGENTS.md — Omni-Scraper v1.0 Engineering Map

> Keep this file concise (~90 lines). Deep documentation lives in `docs/`. Every recurring bug becomes a permanent test, eval, or lint rule.

## Quick Commands

- **Run full verification sensor:** `./scripts/check_all.sh`
- **Unit + API + Preflight tests:** `.venv/bin/pytest -q`
- **AI, Hybrid RAG `Recall@K` & OWASP LLM01 Evals:** `.venv/bin/python evals/run_evals.py`
- **Lint:** `.venv/bin/flake8 src/ tests/ evals/`
- **Launch Web Console + API v1:** `.venv/bin/omni-scraper serve --host 127.0.0.1 --port 8000`
- **Hardened Container:** `docker compose up --build` (add `--profile tor` for isolated Tor sidecar)

## Architecture Map

| Area | Path | Responsibility |
| :--- | :--- | :--- |
| Config & Readiness | `src/omni_scraper/config/settings.py` | YAML + env overrides; never commit `.env` |
| Security & Auth | `src/omni_scraper/core/security.py` | SSRF RFC1918/metadata block, scrypt hashing, HMAC tokens, DNS TXT domain verification, log scrubbing |
| Resilience | `src/omni_scraper/core/resilience.py` | Single-flight LRU+TTL+jitter cache, Token-Bucket 429 limiter, per-provider Circuit Breakers, backoff+jitter |
| Storage | `src/omni_scraper/core/storage.py` | SQLite WAL, leftmost-prefix composite indexes, keyset cursor pagination, idempotency, FTS5 BM25 table |
| Async Queue & SSE | `src/omni_scraper/core/job_queue.py` | Bounded worker pool, Dead-Letter Queue (DLQ), live SSE Pub/Sub event bus |
| Observability | `src/omni_scraper/core/telemetry.py` | Structured JSON logs, RequestTrace spans, Google Four Golden Signals (`p50`/`p95`/`p99`, RPS, errors, saturation) |
| Leak & OSINT Modules | `src/omni_scraper/modules/` | k-anonymity passwords, email/staff leaks, 22+ secrets & Luhn PII, DNS/DMARC/RDAP/crt.sh/Wayback/urlscan, Brand Radar, Shodan InternetDB, offline phone, username footprint, pure-Python EXIF/PDF/OOXML forensics, fail-closed Tor crawler |
| Hybrid RAG & AI | `src/omni_scraper/ai/` | FTS5 BM25 + semantic cosine vectors -> RRF -> rerank, OWASP LLM01 prompt guard, complexity model router + deterministic grounded fallback |
| Web & API v1 | `src/omni_scraper/api/` & `src/omni_scraper/web/` | FastAPI modular monolith, `/api/v1/*`, SSE stream, security headers, SEO/Preflight (`/llms.txt`, `/robots.txt`, `/sitemap.xml`, `/privacy`, `/terms`, `404`/`500`) |

## Deep Documentation

- System Design & AI Architecture: `docs/architecture.md`
- Complete Individual, Organization & Brand OSINT Catalog: `docs/osint-capabilities.md`
- Testing, Evals & Preflight Gates: `docs/testing-and-evals.md`
- Session Shift Notes & Feature Ledger: `PROGRESS.md`, `features.json`

## Non-Negotiable Invariants

1. **Zero plaintext password storage/transmission:** Password checks MUST use k-anonymity 5-char SHA-1 prefix (`Add-Padding: true`) and never log or persist raw passwords.
2. **Fail-closed OPSEC & SSRF protection:** `.onion` traffic MUST stay on `socks5h://`; clearnet fetches MUST block RFC1918, loopback, and `169.254.169.254`.
3. **Ethical scope & domain verification:** Bulk staff breach audits (>3 emails) require DNS TXT domain verification when `OMNI_REQUIRE_DOMAIN_VERIFICATION=true`; username/archive hits are labeled `possible` unverified leads.
4. **Grounded AI only:** Untrusted OSINT content MUST be sandboxed in `<untrusted_osint_evidence>` delimiters and every cited `finding_id` / `source_url` MUST be post-validated in code.
5. **Backward compatibility:** Preserve all v0.4.0 CLI commands (`crawl`, `scrape`, `breach-check`, `shodan-search`, `shodan-host`) and legacy Python imports.
