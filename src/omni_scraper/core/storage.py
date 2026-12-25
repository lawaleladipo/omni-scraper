"""SQLite WAL ACID storage layer with leftmost-prefix composite indexes, cursor pagination, idempotency, and FTS5 RAG."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple
import uuid

from ..config.settings import config

SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}

MAX_PAGE_LIMIT = 100


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def encode_cursor(sort_val: Any, row_id: str) -> str:
    raw = json.dumps([sort_val, row_id], separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(cursor: Optional[str]) -> Optional[Tuple[Any, str]]:
    if not cursor:
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        vals = json.loads(raw.decode("utf-8"))
        if isinstance(vals, list) and len(vals) == 2:
            return vals[0], str(vals[1])
    except Exception:
        return None
    return None


class Storage:
    """Thread-safe SQLite WAL repository with keyset cursor pagination and FTS5 hybrid search support."""

    def __init__(self, db_path: Optional[str] = None):
        raw_path = db_path or config.get("platform.database_path", "data/omni_scraper.db")
        if raw_path == ":memory:":
            self.db_path = ":memory:"
        else:
            p = Path(raw_path)
            if not p.is_absolute():
                p = Path(config.base_dir) / p
            p.parent.mkdir(parents=True, exist_ok=True)
            self.db_path = str(p)
        self._lock = threading.RLock()
        self._memory_conn: Optional[sqlite3.Connection] = None
        if self.db_path == ":memory:":
            self._memory_conn = self._open_connection()
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if self.db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._memory_conn is not None:
                conn = self._memory_conn
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
            else:
                conn = self._open_connection()
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

    def _init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS organizations (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'community',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    full_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'individual',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (org_id) REFERENCES organizations(id)
                );

                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    exp INTEGER NOT NULL,
                    revoked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL DEFAULT 'org_analyst',
                    created_at TEXT NOT NULL,
                    last_used_at TEXT,
                    revoked_at TEXT,
                    FOREIGN KEY (org_id) REFERENCES organizations(id)
                );

                CREATE TABLE IF NOT EXISTS verified_domains (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    verification_token TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    verified_at TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (org_id, domain),
                    FOREIGN KEY (org_id) REFERENCES organizations(id)
                );

                CREATE TABLE IF NOT EXISTS scan_jobs (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    user_id TEXT,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scope_attestation TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    severity TEXT NOT NULL DEFAULT 'info',
                    summary_json TEXT,
                    ai_analysis_json TEXT,
                    trace_json TEXT,
                    error_message TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS scan_findings (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    collector TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    severity_rank INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    source_url TEXT,
                    confidence TEXT NOT NULL DEFAULT 'verified',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS monitored_assets (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    asset_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    label TEXT NOT NULL,
                    interval_hours INTEGER NOT NULL DEFAULT 24,
                    last_scan_id TEXT,
                    last_risk_score INTEGER NOT NULL DEFAULT 0,
                    last_findings_count INTEGER NOT NULL DEFAULT 0,
                    last_scanned_at TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (org_id, asset_type, value)
                );

                CREATE TABLE IF NOT EXISTS crawled_leaks (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    indicator_value TEXT NOT NULL,
                    domain_hint TEXT,
                    snippet TEXT,
                    discovered_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    org_id TEXT NOT NULL,
                    idem_key TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (org_id, idem_key)
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    actor_id TEXT,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    request_id TEXT,
                    metadata_json TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ai_eval_feedback (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    rating TEXT NOT NULL,
                    correction TEXT,
                    analyst_id TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rag_chunks (
                    id TEXT PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5(
                    id UNINDEXED,
                    title,
                    category,
                    content,
                    tags,
                    tokenize = 'porter unicode61'
                );

                -- Composite indexes obeying the leftmost-prefix rule
                CREATE INDEX IF NOT EXISTS idx_jobs_org_created
                    ON scan_jobs(org_id, created_at DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_job_sev_id
                    ON scan_findings(job_id, severity_rank DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_org_type_val
                    ON scan_findings(org_id, entity_type, normalized_value);
                CREATE INDEX IF NOT EXISTS idx_crawled_domain_val
                    ON crawled_leaks(domain_hint, indicator_value);
                CREATE INDEX IF NOT EXISTS idx_audit_org_created
                    ON audit_logs(org_id, created_at DESC, id DESC);
                """
            )
            # Ensure default public/individual workspace org exists
            now = utc_now_iso()
            conn.execute(
                """
                INSERT OR IGNORE INTO organizations (id, name, plan, created_at)
                VALUES ('org_public', 'Individual & Evaluation Workspace', 'community', ?)
                """,
                (now,),
            )

    def ping(self) -> bool:
        try:
            with self.transaction() as conn:
                row = conn.execute("SELECT 1 AS ok").fetchone()
                return bool(row and row["ok"] == 1)
        except Exception:
            return False

    def ensure_workspace(self, org_id: str, name: str = "Isolated Anonymous Session") -> None:
        """Ensure an isolated per-browser anonymous workspace row exists."""
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO organizations (id, name, plan, created_at)
                VALUES (?, ?, 'community', ?)
                """,
                (org_id, name, utc_now_iso()),
            )

    # --- Organizations & Users ---

    def create_user_and_org(
        self,
        *,
        email: str,
        full_name: str,
        password_hash: str,
        org_name: Optional[str] = None,
        role: str = "org_admin",
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        org_id = f"org_{uuid.uuid4().hex[:12]}"
        norm_email = email.strip().lower()
        final_org_name = (org_name or f"{full_name}'s Workspace").strip()
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO organizations (id, name, plan, created_at) VALUES (?, ?, 'enterprise', ?)",
                (org_id, final_org_name, now),
            )
            conn.execute(
                """
                INSERT INTO users (id, org_id, email, full_name, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, org_id, norm_email, full_name.strip(), password_hash, role, now),
            )
        return {
            "id": user_id,
            "org_id": org_id,
            "org_name": final_org_name,
            "email": norm_email,
            "full_name": full_name.strip(),
            "role": role,
            "created_at": now,
        }

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT u.*, o.name AS org_name
                FROM users u
                JOIN organizations o ON o.id = u.org_id
                WHERE u.email = ?
                """,
                (email.strip().lower(),),
            ).fetchone()
            return dict(row) if row else None

    def revoke_token(self, jti: str, exp: int) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, exp, revoked_at) VALUES (?, ?, ?)",
                (jti, exp, utc_now_iso()),
            )

    def is_token_revoked(self, jti: str) -> bool:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
            ).fetchone()
            return row is not None

    def create_api_key(
        self,
        *,
        org_id: str,
        user_id: str,
        name: str,
        key_prefix: str,
        key_hash: str,
        role: str = "org_analyst",
    ) -> Dict[str, Any]:
        key_id = f"key_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO api_keys (id, org_id, user_id, name, key_prefix, key_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (key_id, org_id, user_id, name.strip(), key_prefix, key_hash, role, now),
            )
        return {
            "id": key_id,
            "name": name.strip(),
            "key_prefix": key_prefix,
            "role": role,
            "created_at": now,
        }

    def lookup_api_key(self, key_hash: str) -> Optional[Dict[str, Any]]:
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT k.*, u.email
                FROM api_keys k
                LEFT JOIN users u ON u.id = k.user_id
                WHERE k.key_hash = ? AND k.revoked_at IS NULL
                """,
                (key_hash,),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                    (utc_now_iso(), row["id"]),
                )
                return dict(row)
            return None

    # --- Verified Domains (Organization Authorization) ---

    def upsert_domain_challenge(
        self, org_id: str, domain: str, verification_token: str
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        dom_id = f"dom_{uuid.uuid4().hex[:12]}"
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM verified_domains WHERE org_id = ? AND domain = ?",
                (org_id, domain),
            ).fetchone()
            if existing:
                return dict(existing)
            conn.execute(
                """
                INSERT INTO verified_domains (id, org_id, domain, verification_token, status, created_at)
                VALUES (?, ?, ?, ?, 'pending', ?)
                """,
                (dom_id, org_id, domain, verification_token, now),
            )
            row = conn.execute(
                "SELECT * FROM verified_domains WHERE id = ?", (dom_id,)
            ).fetchone()
            return dict(row)

    def mark_domain_verified(self, org_id: str, domain: str) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE verified_domains
                SET status = 'verified', verified_at = ?
                WHERE org_id = ? AND domain = ?
                """,
                (now, org_id, domain),
            )
            row = conn.execute(
                "SELECT * FROM verified_domains WHERE org_id = ? AND domain = ?",
                (org_id, domain),
            ).fetchone()
            return dict(row) if row else None

    def is_domain_verified(self, org_id: str, domain: str) -> bool:
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM verified_domains
                WHERE org_id = ? AND domain = ? AND status = 'verified'
                """,
                (org_id, domain.strip().lower()),
            ).fetchone()
            return row is not None

    def list_domains(self, org_id: str) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM verified_domains WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Idempotency Keys ---

    def get_idempotency(self, org_id: str, idem_key: str) -> Optional[Dict[str, Any]]:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM idempotency_keys WHERE org_id = ? AND idem_key = ?",
                (org_id, idem_key),
            ).fetchone()
            if not row:
                return None
            return {
                "resource_id": row["resource_id"],
                "response": json.loads(row["response_json"]),
            }

    def save_idempotency(
        self, org_id: str, idem_key: str, resource_id: str, response_payload: Dict[str, Any]
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO idempotency_keys (org_id, idem_key, resource_id, response_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (org_id, idem_key, resource_id, json.dumps(response_payload), utc_now_iso()),
            )

    # --- Scan Jobs & Findings ---

    def create_scan_job(
        self,
        *,
        org_id: str,
        user_id: Optional[str],
        scan_type: str,
        target: str,
        scope_attestation: str,
    ) -> Dict[str, Any]:
        job_id = f"scan_{uuid.uuid4().hex[:14]}"
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO scan_jobs (
                    id, org_id, user_id, scan_type, target, scope_attestation,
                    status, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?)
                """,
                (job_id, org_id, user_id, scan_type, target, scope_attestation, now, now),
            )
            row = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
            return self._hydrate_job(dict(row))

    def update_scan_job(
        self,
        job_id: str,
        *,
        status: Optional[str] = None,
        risk_score: Optional[int] = None,
        severity: Optional[str] = None,
        summary: Optional[Dict[str, Any]] = None,
        ai_analysis: Optional[Dict[str, Any]] = None,
        trace: Optional[Dict[str, Any]] = None,
        error_message: Optional[str] = None,
        attempts: Optional[int] = None,
        completed: bool = False,
    ) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        sets = ["updated_at = ?"]
        params: List[Any] = [now]
        if status is not None:
            sets.append("status = ?")
            params.append(status)
        if risk_score is not None:
            sets.append("risk_score = ?")
            params.append(int(risk_score))
        if severity is not None:
            sets.append("severity = ?")
            params.append(severity)
        if summary is not None:
            sets.append("summary_json = ?")
            params.append(json.dumps(summary, ensure_ascii=False))
        if ai_analysis is not None:
            sets.append("ai_analysis_json = ?")
            params.append(json.dumps(ai_analysis, ensure_ascii=False))
        if trace is not None:
            sets.append("trace_json = ?")
            params.append(json.dumps(trace, ensure_ascii=False))
        if error_message is not None:
            sets.append("error_message = ?")
            params.append(error_message)
        if attempts is not None:
            sets.append("attempts = ?")
            params.append(int(attempts))
        if completed:
            sets.append("completed_at = ?")
            params.append(now)

        params.append(job_id)
        with self.transaction() as conn:
            conn.execute(f"UPDATE scan_jobs SET {', '.join(sets)} WHERE id = ?", params)
            row = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
            return self._hydrate_job(dict(row)) if row else None

    def get_scan_job(self, job_id: str, org_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self.transaction() as conn:
            if org_id:
                row = conn.execute(
                    "SELECT * FROM scan_jobs WHERE id = ? AND org_id = ?",
                    (job_id, org_id),
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
            return self._hydrate_job(dict(row)) if row else None

    def list_scan_jobs_cursor(
        self,
        org_id: str,
        *,
        after: Optional[str] = None,
        limit: int = 25,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        cap = max(1, min(MAX_PAGE_LIMIT, int(limit)))
        decoded = decode_cursor(after)
        with self.transaction() as conn:
            if decoded:
                cursor_created, cursor_id = decoded
                rows = conn.execute(
                    """
                    SELECT * FROM scan_jobs
                    WHERE org_id = ? AND (created_at < ? OR (created_at = ? AND id < ?))
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (org_id, cursor_created, cursor_created, cursor_id, cap + 1),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM scan_jobs
                    WHERE org_id = ?
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (org_id, cap + 1),
                ).fetchall()
        has_more = len(rows) > cap
        page_rows = [self._hydrate_job(dict(r)) for r in rows[:cap]]
        next_cursor = (
            encode_cursor(page_rows[-1]["created_at"], page_rows[-1]["id"])
            if has_more and page_rows
            else None
        )
        return page_rows, next_cursor

    def add_findings(self, job_id: str, org_id: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not findings:
            return []
        now = utc_now_iso()
        stored: List[Dict[str, Any]] = []
        with self.transaction() as conn:
            for item in findings:
                fid = item.get("id") or f"fnd_{uuid.uuid4().hex[:12]}"
                sev = (item.get("severity") or "info").lower()
                rank = SEVERITY_RANK.get(sev, 1)
                evidence = item.get("evidence") or {}
                record = {
                    "id": fid,
                    "job_id": job_id,
                    "org_id": org_id,
                    "collector": item.get("collector", "core"),
                    "category": item.get("category", "general"),
                    "severity": sev,
                    "severity_rank": rank,
                    "title": item.get("title", "OSINT Finding"),
                    "entity_type": item.get("entity_type", "indicator"),
                    "normalized_value": str(item.get("normalized_value", "")),
                    "evidence": evidence,
                    "source_url": item.get("source_url"),
                    "confidence": item.get("confidence", "verified"),
                    "created_at": now,
                }
                conn.execute(
                    """
                    INSERT OR REPLACE INTO scan_findings (
                        id, job_id, org_id, collector, category, severity, severity_rank,
                        title, entity_type, normalized_value, evidence_json, source_url,
                        confidence, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fid,
                        job_id,
                        org_id,
                        record["collector"],
                        record["category"],
                        sev,
                        rank,
                        record["title"],
                        record["entity_type"],
                        record["normalized_value"],
                        json.dumps(evidence, ensure_ascii=False),
                        record["source_url"],
                        record["confidence"],
                        now,
                    ),
                )
                stored.append(record)
        return stored

    def list_findings_cursor(
        self,
        job_id: str,
        *,
        after: Optional[str] = None,
        limit: int = 50,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        cap = max(1, min(MAX_PAGE_LIMIT, int(limit)))
        decoded = decode_cursor(after)
        with self.transaction() as conn:
            if decoded:
                cursor_rank, cursor_id = decoded
                rows = conn.execute(
                    """
                    SELECT * FROM scan_findings
                    WHERE job_id = ? AND (severity_rank < ? OR (severity_rank = ? AND id < ?))
                    ORDER BY severity_rank DESC, id DESC
                    LIMIT ?
                    """,
                    (job_id, int(cursor_rank), int(cursor_rank), cursor_id, cap + 1),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM scan_findings
                    WHERE job_id = ?
                    ORDER BY severity_rank DESC, id DESC
                    LIMIT ?
                    """,
                    (job_id, cap + 1),
                ).fetchall()
        has_more = len(rows) > cap
        page_rows = [self._hydrate_finding(dict(r)) for r in rows[:cap]]
        next_cursor = (
            encode_cursor(page_rows[-1]["severity_rank"], page_rows[-1]["id"])
            if has_more and page_rows
            else None
        )
        return page_rows, next_cursor

    def get_all_findings(self, job_id: str) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM scan_findings
                WHERE job_id = ?
                ORDER BY severity_rank DESC, id DESC
                """,
                (job_id,),
            ).fetchall()
            return [self._hydrate_finding(dict(r)) for r in rows]

    # --- Crawled Leak Index (Correlates Tor/Clearnet Crawls with Breach Lookups) ---

    def index_crawled_leak(
        self,
        *,
        org_id: str,
        url: str,
        content_sha256: str,
        indicator_type: str,
        indicator_value: str,
        domain_hint: Optional[str] = None,
        snippet: str = "",
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO crawled_leaks (
                    id, org_id, url, content_sha256, indicator_type, indicator_value,
                    domain_hint, snippet, discovered_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"clk_{uuid.uuid4().hex[:12]}",
                    org_id,
                    url,
                    content_sha256,
                    indicator_type,
                    indicator_value,
                    (domain_hint or "").lower(),
                    snippet[:400],
                    utc_now_iso(),
                ),
            )

    def search_crawled_leaks(self, term: str, limit: int = 25) -> List[Dict[str, Any]]:
        clean = (term or "").strip().lower()
        if not clean:
            return []
        like = f"%{clean}%"
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM crawled_leaks
                WHERE LOWER(indicator_value) LIKE ? OR domain_hint = ?
                ORDER BY discovered_at DESC
                LIMIT ?
                """,
                (like, clean, max(1, min(100, limit))),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Monitored Assets (Watchlists) ---

    def create_monitored_asset(
        self,
        *,
        org_id: str,
        asset_type: str,
        value: str,
        label: str,
        interval_hours: int = 24,
    ) -> Dict[str, Any]:
        asset_id = f"ast_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        norm_val = value.strip().lower()
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM monitored_assets WHERE org_id = ? AND asset_type = ? AND value = ?",
                (org_id, asset_type, norm_val),
            ).fetchone()
            if existing:
                return dict(existing)
            conn.execute(
                """
                INSERT INTO monitored_assets (
                    id, org_id, asset_type, value, label, interval_hours, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (asset_id, org_id, asset_type, norm_val, label.strip(), int(interval_hours), now),
            )
            row = conn.execute("SELECT * FROM monitored_assets WHERE id = ?", (asset_id,)).fetchone()
            return dict(row)

    def list_monitored_assets(self, org_id: str) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM monitored_assets WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_monitored_asset_scan(
        self, asset_id: str, scan_id: str, risk_score: int, findings_count: int
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE monitored_assets
                SET last_scan_id = ?, last_risk_score = ?, last_findings_count = ?, last_scanned_at = ?
                WHERE id = ?
                """,
                (scan_id, int(risk_score), int(findings_count), utc_now_iso(), asset_id),
            )

    def delete_monitored_asset(self, org_id: str, asset_id: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM monitored_assets WHERE org_id = ? AND id = ?",
                (org_id, asset_id),
            )
            return cur.rowcount > 0

    # --- Audit Logs & AI Eval Feedback ---

    def write_audit_log(
        self,
        *,
        org_id: str,
        actor_id: Optional[str],
        action: str,
        target: str,
        outcome: str,
        request_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    id, org_id, actor_id, action, target, outcome, request_id, metadata_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"aud_{uuid.uuid4().hex[:12]}",
                    org_id,
                    actor_id,
                    action,
                    target,
                    outcome,
                    request_id,
                    json.dumps(metadata or {}, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )

    def list_audit_logs_cursor(
        self, org_id: str, *, after: Optional[str] = None, limit: int = 25
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        cap = max(1, min(MAX_PAGE_LIMIT, int(limit)))
        decoded = decode_cursor(after)
        with self.transaction() as conn:
            if decoded:
                c_ts, c_id = decoded
                rows = conn.execute(
                    """
                    SELECT * FROM audit_logs
                    WHERE org_id = ? AND (created_at < ? OR (created_at = ? AND id < ?))
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (org_id, c_ts, c_ts, c_id, cap + 1),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM audit_logs
                    WHERE org_id = ?
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (org_id, cap + 1),
                ).fetchall()
        has_more = len(rows) > cap
        items = []
        for r in rows[:cap]:
            d = dict(r)
            d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
            items.append(d)
        next_cursor = (
            encode_cursor(items[-1]["created_at"], items[-1]["id"])
            if has_more and items
            else None
        )
        return items, next_cursor

    def save_ai_feedback(
        self,
        *,
        org_id: str,
        job_id: str,
        rating: str,
        correction: Optional[str] = None,
        analyst_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        fb_id = f"fbk_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO ai_eval_feedback (id, org_id, job_id, rating, correction, analyst_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (fb_id, org_id, job_id, rating, correction, analyst_id, now),
            )
        return {
            "id": fb_id,
            "job_id": job_id,
            "rating": rating,
            "correction": correction,
            "created_at": now,
        }

    def list_ai_feedback(self, org_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM ai_eval_feedback
                WHERE org_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (org_id, max(1, min(100, limit))),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Hybrid RAG Chunks (SQLite FTS5 BM25) ---

    def upsert_rag_chunks(self, chunks: List[Dict[str, Any]]) -> int:
        with self.transaction() as conn:
            conn.execute("DELETE FROM rag_chunks")
            conn.execute("DELETE FROM rag_chunks_fts")
            for c in chunks:
                tags_str = " ".join(c.get("tags", []))
                conn.execute(
                    """
                    INSERT INTO rag_chunks (id, doc_id, title, category, source_url, content, tags)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c["id"],
                        c["doc_id"],
                        c["title"],
                        c["category"],
                        c["source_url"],
                        c["content"],
                        tags_str,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO rag_chunks_fts (id, title, category, content, tags)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (c["id"], c["title"], c["category"], c["content"], tags_str),
                )
        return len(chunks)

    def search_rag_bm25(self, fts_query: str, limit: int = 10) -> List[Dict[str, Any]]:
        if not fts_query.strip():
            return []
        with self.transaction() as conn:
            try:
                rows = conn.execute(
                    """
                    SELECT r.*, bm25(rag_chunks_fts, 2.0, 1.5, 1.0, 2.0) AS bm25_score
                    FROM rag_chunks_fts
                    JOIN rag_chunks r ON r.id = rag_chunks_fts.id
                    WHERE rag_chunks_fts MATCH ?
                    ORDER BY bm25_score ASC
                    LIMIT ?
                    """,
                    (fts_query, max(1, min(50, limit))),
                ).fetchall()
                return [dict(r) for r in rows]
            except sqlite3.OperationalError:
                return []

    def get_all_rag_chunks(self) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute("SELECT * FROM rag_chunks").fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _hydrate_job(row: Dict[str, Any]) -> Dict[str, Any]:
        for key, target in (
            ("summary_json", "summary"),
            ("ai_analysis_json", "ai_analysis"),
            ("trace_json", "trace"),
        ):
            raw = row.pop(key, None)
            row[target] = json.loads(raw) if raw else None
        return row

    @staticmethod
    def _hydrate_finding(row: Dict[str, Any]) -> Dict[str, Any]:
        raw = row.pop("evidence_json", None)
        row["evidence"] = json.loads(raw) if raw else {}
        return row
