# Omni-Scraper v1.0 — System Design & AI Architecture

Omni-Scraper v1.0 evolves the v0.4.0 async Tor OSINT CLI into a production-ready **Modular Monolith** serving organizations, brands, and individuals via Web Console, versioned REST API (`/api/v1`), live Server-Sent Events (`SSE`), and CLI.

---

## 1. System Design Architecture (10 Pillars)

```text
                       +-------------------------------------------+
                       |  API Gateway & Security Middleware        |
                       |  - Request ID / Trace ID + Server-Timing  |
                       |  - Token-Bucket Rate Limiter (HTTP 429)   |
                       |  - Strict CSP / HSTS / XFO / XCTO Headers |
                       |  - scrypt AuthN + Server-Side AuthZ       |
                       +---------------------+---------------------+
                                             |
                  +--------------------------+--------------------------+
                  |                                                     |
                  v                                                     v
  +-------------------------------+                     +-------------------------------+
  | Instant Zero-Knowledge Tools  |                     | Async Job Queue + Worker Pool |
  | - Browser k-Anon Password API |                     | - 202 Accepted + Idempotency  |
  | - 22+ Secret & Luhn PII Scan  |                     | - Bounded Workers + Backoff   |
  | - 100% Offline Phone OSINT    |                     | - Dead-Letter Queue (DLQ)     |
  | - Pure-Python File/EXIF Meta  |                     | - Live SSE Pub/Sub Event Bus  |
  +-------------------------------+                     +---------------+---------------+
                                                                        |
                                                                        v
                                                        +-------------------------------+
                                                        | Fixed Deterministic OSINT DAG |
                                                        | - Single-Flight LRU+TTL Cache |
                                                        | - Per-Provider Circuit Breaker|
                                                        | - SSRF + Fail-Closed Tor Guard|
                                                        +---------------+---------------+
                                                                        |
                                    +-----------------------------------+-----------------------------------+
                                    v                                                                       v
                     +-----------------------------+                                         +-----------------------------+
                     | SQLite WAL ACID Storage     |                                         | Hybrid RAG + AI Analyst     |
                     | - Leftmost-Prefix Indexes   |                                         | - FTS5 BM25 + Cosine Vector |
                     | - Keyset Cursor Pagination  |                                         | - RRF Fusion + Reranker     |
                     | - Crawled Leak Index        |                                         | - OWASP LLM01 Prompt Guard  |
                     | - Audit Logs & AI Feedback  |                                         | - Complexity Model Router   |
                     +-----------------------------+                                         +-----------------------------+
```

1. **Stateless Modular Monolith:** One cohesive codebase and container (`< 150 MB` multi-stage build) with externalizable DB and signed short-lived tokens + server-side `jti` revocation.
2. **Cache-Aside + Single-Flight Stampede Protection (`core/resilience.py`):** Per-key `asyncio.Lock` coalesces concurrent upstream OSINT lookups, LRU caps memory, random TTL jitter prevents thundering-herd expiry, and delete-on-write guarantees clean invalidation.
3. **SQL First + Leftmost-Prefix Composite Indexes (`core/storage.py`):** SQLite WAL mode with ACID transactions, composite indexes `(org_id, created_at DESC, id DESC)`, `(job_id, severity_rank DESC, id DESC)`, `(org_id, entity_type, normalized_value)`, and zero deep `OFFSET` queries.
4. **Async Queue + Idempotency + DLQ (`core/job_queue.py`):** Decouples `POST /api/v1/scans` (`202 Accepted` + `Idempotency-Key`) from slow multi-provider fan-out with bounded workers and Dead-Letter Queue capture.
5. **Versioned API Contracts + Keyset Cursor Pagination (`api/app.py`):** Uniform `{ok, data, meta}` / `{ok, error}` envelopes on `/api/v1/*`, cursor pagination (`?after=<cursor>&limit=25`, max `100`), and per-provider Circuit Breakers (`CLOSED -> OPEN -> HALF_OPEN`).
6. **Real-Time Push via SSE (`GET /api/v1/scans/{id}/stream`):** Streams live collector events and findings over plain HTTP `text/event-stream` with history replay for late subscribers.
7. **Defense-in-Depth Security (`core/security.py`):** RFC1918/loopback/`169.254.169.254` SSRF validator, fail-closed Tor `socks5h://`, salted `scrypt` password hashing, SHA-256 hashed API keys, DNS TXT domain verification for bulk staff audits, and automatic log secret scrubbing.
8. **Observability (`core/telemetry.py`):** Structured JSON logs with `request_id`/`trace_id`, per-stage `RequestTrace` spans, and **Google's Four Golden Signals** (`p50`/`p95`/`p99` latency, 60s RPS traffic, 5xx error rate, queue/in-flight saturation) on `/api/v1/metrics` and `/api/health`.

---

## 2. AI Engineering Architecture (5 Pillars)

1. **LLM Mechanics & Grounding (`ai/analyst.py`):** Byte-identical static system prompt + JSON schema prefix for KV-cache/TTFT acceleration, low temperature (`0.1`), strict Pydantic `ExposureAnalysisSchema` output, and explicit `"Unverified / Telemetry Boundary"` reporting.
2. **Hybrid RAG (`ai/hybrid_rag.py` & `ai/knowledge_base.py`):** Combines **SQLite FTS5 BM25** (exact `AKIA`, `DMARC`, `p=none`, `CVE`, port numbers) + **256-dim semantic cosine vectors** (synonym + character n-gram recall for paraphrases) fused with **Reciprocal Rank Fusion (RRF)** and tag/category reranking — every chunk carries verifiable `source_url` provenance.
3. **Fixed Workflow + OWASP LLM01 Defense (`ai/prompt_guard.py`):** Uses a fixed deterministic collector DAG instead of an unconstrained agent loop. All external OSINT snippets are scanned for prompt injections, stripped of control tokens, sandboxed inside `<untrusted_osint_evidence>` tags, and post-validated in Python so fabricated citations and risk-score suppression are impossible.
4. **Evals-Driven Development (`evals/` + `/api/v1/feedback`):** Automated eval suite validates Hybrid RAG `Recall@3 >= 0.90`, prompt-injection resistance, secret/Luhn-PII precision, and SSRF boundaries. Analysts submit `👍`/`👎` + corrections straight into `ai_eval_feedback`.
5. **Complexity-Based Model Routing:** Routes routine single-entity checks to fast/small tier (`gemini-2.5-flash-lite`) and escalates multi-source organization/staff audits to deep tier (`gemini-2.5-flash`), with a zero-key deterministic grounded synthesis fallback offline.
