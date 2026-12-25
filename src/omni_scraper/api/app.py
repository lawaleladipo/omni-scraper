"""FastAPI Modular Monolith: Versioned /api/v1, SSE Streaming, Auth, Rate Limiting, Security Headers & Preflight."""

from __future__ import annotations

from contextlib import asynccontextmanager
import csv
import io
from pathlib import Path
import time
from typing import Any, Dict, List, Optional
import uuid

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import __version__
from ..config.settings import config
from ..core.security import (
    SSRFError,
    create_access_token,
    create_anon_workspace_cookie,
    generate_api_key,
    generate_domain_challenge,
    hash_api_key,
    hash_password,
    validate_domain,
    validate_public_ip,
    validate_public_url,
    verify_access_token,
    verify_anon_workspace_cookie,
    verify_domain_txt,
    verify_password,
)
from ..core.telemetry import golden_signals, request_id_var, trace_id_var
from ..core.tor_manager import TorManager
from ..core.turnstile import (
    get_public_sitekey,
    is_turnstile_enabled,
    verify_turnstile_token,
)
from ..modules.identity_osint import analyze_file_metadata, analyze_phone_offline
from ..modules.leak_intelligence import EMAIL_VALID_RE, validate_email
from ..modules.pii_secret_scanner import scan_text_for_exposure
from ..utils.logger import setup_logger
from .runtime import PlatformRuntime
from .schemas import (
    ApiKeyCreateRequest,
    CisaKevRequest,
    DomainChallengeRequest,
    FeedbackRequest,
    LoginRequest,
    PasswordCheckRequest,
    PhoneIntelRequest,
    PIIScanRequest,
    RagSearchRequest,
    RegisterRequest,
    ScanCreateRequest,
    ThreatFeedRequest,
    WatchlistCreateRequest,
    WebhookTestRequest,
)

logger = setup_logger(__name__)

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"

MAX_JSON_BODY_BYTES = 512 * 1024        # 512 KB cap on JSON API payloads
MAX_UPLOAD_BODY_BYTES = 12 * 1024 * 1024  # 12 MB cap on file-metadata uploads
ANON_WORKSPACE_COOKIE = "omni_ws"
# Equalizes scrypt timing when login email does not exist (prevents email enumeration)
_DUMMY_PASSWORD_HASH = hash_password("DummyTimingDefensePassphrase!2026")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' https://challenges.cloudflare.com; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' https://challenges.cloudflare.com; "
        "frame-src https://challenges.cloudflare.com; "
        "font-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


def _ok(data: Any, *, meta: Optional[Dict[str, Any]] = None, status_code: int = 200) -> JSONResponse:
    m = {"request_id": request_id_var.get("-")}
    if meta:
        m.update(meta)
    return JSONResponse(status_code=status_code, content={"ok": True, "data": data, "meta": m})


def _err(code: str, message: str, *, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "ok": False,
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id_var.get("-"),
            },
        },
    )


def _read_template(name: str) -> str:
    path = TEMPLATES_DIR / name
    if not path.exists():
        return f"<!doctype html><html lang='en'><body><h1>{name}</h1></body></html>"
    return path.read_text(encoding="utf-8")


def _scan_to_markdown(job: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    ai = job.get("ai_analysis") or {}
    lines = [
        "# Omni-Scraper Exposure & OSINT Intelligence Report",
        "",
        f"- **Scan ID:** `{job['id']}`",
        f"- **Type:** `{job['scan_type']}`",
        f"- **Target:** `{job['target']}`",
        f"- **Status:** `{job['status']}`",
        f"- **Risk Score:** **{job['risk_score']}/100** (`{job['severity'].upper()}`)",
        f"- **Completed At:** `{job.get('completed_at') or job.get('updated_at')}`",
        "",
        "## Executive Summary",
        ai.get("executive_summary", "No executive summary generated."),
        "",
        "## Attack Path Assessment",
        ai.get("attack_path_summary", "N/A"),
        "",
        f"## Findings ({len(findings)})",
        "",
        "| Severity | Category | Collector | Title | Entity | Confidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in findings:
        title = str(f.get("title", "")).replace("|", "/")
        lines.append(
            f"| {f['severity'].upper()} | {f['category']} | {f['collector']} | {title} | `{f['normalized_value']}` | {f['confidence']} |"
        )
    lines.extend(["", "## Grounded Remediation Playbook", ""])
    for idx, step in enumerate(ai.get("remediation_steps") or [], start=1):
        lines.append(f"{idx}. **[{step.get('priority', 'P2')}] {step.get('action')}**")
        lines.append(f"   - {step.get('rationale')}")
        if step.get("source_url"):
            lines.append(f"   - Reference: {step['source_url']}")
    if ai.get("uncertainties"):
        lines.extend(["", "## Uncertainties & Telemetry Boundaries", ""])
        for u in ai["uncertainties"]:
            lines.append(f"- {u}")
    lines.append("")
    lines.append("---")
    lines.append("Generated by Omni-Scraper v1.0 (Authorized Defensive OSINT Platform).")
    return "\n".join(lines)


def create_app(db_path: Optional[str] = None) -> FastAPI:
    runtime = PlatformRuntime(db_path=db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await runtime.start()
        try:
            yield
        finally:
            await runtime.stop()

    app = FastAPI(
        title="Omni-Scraper — Leak Intelligence, Brand Protection & OSINT Platform",
        version=__version__,
        description=(
            "Authorized defensive OSINT & breach exposure intelligence platform for organizations, "
            "brands, and individuals."
        ),
        lifespan=lifespan,
    )
    app.state.runtime = runtime

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # --- Middleware: Request ID, Security Headers, Rate Limiting, Four Golden Signals ---

    @app.middleware("http")
    async def gateway_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-Id") or f"req_{uuid.uuid4().hex[:12]}"
        trc_id = request.headers.get("X-Trace-Id") or f"trc_{uuid.uuid4().hex[:12]}"
        tok_req = request_id_var.set(req_id)
        tok_trc = trace_id_var.set(trc_id)
        t0 = time.perf_counter()
        golden_signals.in_flight += 1

        try:
            # Hard request body-size cap before payload parsing (DoS / OOM defense)
            if request.url.path.startswith("/api/"):
                cl_hdr = request.headers.get("content-length")
                if cl_hdr:
                    try:
                        cl_val = int(cl_hdr)
                    except ValueError:
                        cl_val = 0
                    limit_bytes = (
                        MAX_UPLOAD_BODY_BYTES
                        if request.url.path == "/api/v1/tools/file-metadata"
                        else MAX_JSON_BODY_BYTES
                    )
                    if cl_val > limit_bytes:
                        latency = (time.perf_counter() - t0) * 1000.0
                        golden_signals.record_request(413, latency)
                        resp = _err(
                            "PAYLOAD_TOO_LARGE",
                            f"Request body exceeds maximum allowed size ({limit_bytes} bytes).",
                            status_code=413,
                        )
                        resp.headers["X-Request-Id"] = req_id
                        for hk, hv in SECURITY_HEADERS.items():
                            resp.headers.setdefault(hk, hv)
                        return resp

            # Token-bucket rate limit on /api/v1/* (exempt /api/health & static pages)
            if request.url.path.startswith("/api/v1/"):
                client_ip = request.client.host if request.client else "local"
                bucket_key = f"{client_ip}:{request.headers.get('X-API-Key', '')[:12]}"
                allowed, retry_after, remaining = runtime.rate_limiter.allow(bucket_key)
                if not allowed:
                    latency = (time.perf_counter() - t0) * 1000.0
                    golden_signals.record_request(429, latency)
                    resp = _err(
                        "RATE_LIMITED",
                        "Too many requests. Please slow down and honor Retry-After.",
                        status_code=429,
                    )
                    resp.headers["Retry-After"] = str(int(max(1, round(retry_after))))
                    resp.headers["X-RateLimit-Remaining"] = "0"
                    resp.headers["X-Request-Id"] = req_id
                    for hk, hv in SECURITY_HEADERS.items():
                        resp.headers.setdefault(hk, hv)
                    return resp
            else:
                remaining = None

            response = await call_next(request)
            latency = (time.perf_counter() - t0) * 1000.0
            golden_signals.record_request(response.status_code, latency)

            new_cookie = getattr(request.state, "new_anon_cookie", None)
            if new_cookie:
                is_prod = str(config.get("platform.env", "development")).lower() == "production"
                response.set_cookie(
                    key=ANON_WORKSPACE_COOKIE,
                    value=new_cookie,
                    httponly=True,
                    secure=is_prod,
                    samesite="lax",
                    max_age=86400 * 7,
                    path="/",
                )

            response.headers["X-Request-Id"] = req_id
            response.headers["X-Trace-Id"] = trc_id
            response.headers["Server-Timing"] = f"total;dur={latency:.2f}"
            if remaining is not None:
                response.headers["X-RateLimit-Remaining"] = str(remaining)
            for hk, hv in SECURITY_HEADERS.items():
                response.headers.setdefault(hk, hv)
            return response
        except Exception as exc:
            latency = (time.perf_counter() - t0) * 1000.0
            golden_signals.record_request(500, latency)
            logger.exception(f"Unhandled server error on {request.url.path}: {exc}")
            if request.url.path.startswith("/api/"):
                resp = _err("INTERNAL_ERROR", "An unexpected server error occurred.", status_code=500)
            else:
                resp = HTMLResponse(_read_template("500.html"), status_code=500)
            resp.headers["X-Request-Id"] = req_id
            for hk, hv in SECURITY_HEADERS.items():
                resp.headers.setdefault(hk, hv)
            return resp
        finally:
            golden_signals.in_flight = max(0, golden_signals.in_flight - 1)
            request_id_var.reset(tok_req)
            trace_id_var.reset(tok_trc)

    @app.exception_handler(StarletteHTTPException)
    async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/api/"):
            resp = _err(f"HTTP_{exc.status_code}", str(exc.detail), status_code=exc.status_code)
        elif exc.status_code == 404:
            resp = HTMLResponse(_read_template("404.html"), status_code=404)
        else:
            resp = HTMLResponse(_read_template("500.html"), status_code=exc.status_code)
        for hk, hv in SECURITY_HEADERS.items():
            resp.headers.setdefault(hk, hv)
        return resp

    # --- Auth Context Dependency (Supports Anonymous Individual Mode + Authenticated Org Mode) ---

    def get_actor(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None),
    ) -> Dict[str, Any]:
        if x_api_key:
            key_rec = runtime.storage.lookup_api_key(hash_api_key(x_api_key.strip()))
            if not key_rec:
                raise HTTPException(status_code=401, detail="Invalid or revoked API key.")
            return {
                "authenticated": True,
                "user_id": key_rec["user_id"],
                "org_id": key_rec["org_id"],
                "email": key_rec.get("email"),
                "role": key_rec["role"],
                "auth_type": "api_key",
            }
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
            claims = verify_access_token(token)
            if not claims or runtime.storage.is_token_revoked(claims["jti"]):
                raise HTTPException(status_code=401, detail="Invalid, expired, or revoked access token.")
            return {
                "authenticated": True,
                "user_id": claims["sub"],
                "org_id": claims["org_id"],
                "email": claims["email"],
                "role": claims["role"],
                "jti": claims["jti"],
                "exp": claims["exp"],
                "auth_type": "bearer",
            }
        # Isolated per-browser signed HttpOnly anonymous workspace (prevents cross-user data bleed)
        existing_ws = verify_anon_workspace_cookie(request.cookies.get(ANON_WORKSPACE_COOKIE))
        if existing_ws:
            ws_id = existing_ws
        else:
            ws_id, cookie_val = create_anon_workspace_cookie()
            request.state.new_anon_cookie = cookie_val
        runtime.storage.ensure_workspace(ws_id)
        return {
            "authenticated": False,
            "user_id": None,
            "org_id": ws_id,
            "email": None,
            "role": "individual",
            "auth_type": "isolated_anonymous_session",
        }

    def require_auth(actor: Dict[str, Any] = Depends(get_actor)) -> Dict[str, Any]:
        if not actor["authenticated"]:
            raise HTTPException(status_code=401, detail="Authentication required for this endpoint.")
        return actor

    async def _require_turnstile(
        request: Request,
        expected_action: str,
        body_token: Optional[str],
        actor: Optional[Dict[str, Any]] = None,
    ) -> Optional[JSONResponse]:
        if not is_turnstile_enabled():
            return None
        if actor and actor.get("auth_type") == "api_key":
            return None
        token = (
            body_token
            or request.headers.get("X-Turnstile-Token")
            or request.headers.get("cf-turnstile-response")
            or ""
        )
        remote_ip = (
            (request.headers.get("CF-Connecting-IP") or "").strip()
            or (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            or (request.client.host if request.client else "")
        )
        ok, detail = await verify_turnstile_token(
            token=token,
            expected_action=expected_action,
            remote_ip=remote_ip,
        )
        if not ok:
            return _err(
                "TURNSTILE_FAILED",
                "Cloudflare Turnstile human verification failed. Please complete the challenge and retry.",
                status_code=403,
            )
        return None

    # --- Health, Public Config & Observability ---

    @app.get("/api/v1/config/public")
    async def public_config():
        return _ok(
            {
                "version": __version__,
                "turnstile_enabled": is_turnstile_enabled(),
                "turnstile_site_key": get_public_sitekey(),
                "serverless_mode": bool(config.get("platform.serverless", False)),
            }
        )

    @app.get("/api/health")
    async def health():
        db_ok = runtime.storage.ping()
        if str(config.get("platform.env", "development")).lower() == "production":
            return _ok(
                {
                    "status": "healthy" if db_ok else "degraded",
                    "version": __version__,
                    "providers": {"ai_llm_provider": config.provider_readiness().get("ai_llm_provider")},
                }
            )
        tor_reachable = TorManager().is_socks_reachable(timeout=0.2)
        return _ok(
            {
                "status": "healthy" if db_ok else "degraded",
                "version": __version__,
                "database": "ok" if db_ok else "error",
                "queue": runtime.job_queue.stats(),
                "cache_hit_rate": runtime.cache.stats()["hit_rate"],
                "tor_socks_reachable": tor_reachable,
                "providers": config.provider_readiness(),
            }
        )

    @app.get("/api/v1/metrics")
    async def metrics(actor: Dict[str, Any] = Depends(get_actor)):
        if (
            str(config.get("platform.env", "development")).lower() == "production"
            and not actor["authenticated"]
        ):
            return _err(
                "UNAUTHORIZED",
                "Authentication required to inspect production telemetry metrics.",
                status_code=401,
            )
        return _ok(
            golden_signals.snapshot(
                cache_stats=runtime.cache.stats(),
                queue_stats=runtime.job_queue.stats(),
                circuits=runtime.circuits.snapshot(),
            )
        )

    # --- Authentication & API Keys ---

    @app.post("/api/v1/auth/register")
    async def register(body: RegisterRequest, request: Request):
        ts_err = await _require_turnstile(request, "signup", body.cf_turnstile_response)
        if ts_err is not None:
            return ts_err
        try:
            clean_email = validate_email(body.email)
            pw_hash = hash_password(body.password)
        except ValueError as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

        if runtime.storage.get_user_by_email(clean_email):
            return _err("CONFLICT", "An account with that email already exists.", status_code=409)

        user = runtime.storage.create_user_and_org(
            email=clean_email,
            full_name=body.full_name,
            password_hash=pw_hash,
            org_name=body.org_name,
            role="org_admin",
        )
        token, _, exp = create_access_token(
            user_id=user["id"], email=user["email"], org_id=user["org_id"], role=user["role"]
        )
        runtime.storage.write_audit_log(
            org_id=user["org_id"],
            actor_id=user["id"],
            action="auth.register",
            target=user["email"],
            outcome="success",
            request_id=request_id_var.get("-"),
        )
        return _ok({"user": user, "access_token": token, "expires_at": exp}, status_code=201)

    @app.post("/api/v1/auth/login")
    async def login(body: LoginRequest, request: Request):
        ts_err = await _require_turnstile(request, "login", body.cf_turnstile_response)
        if ts_err is not None:
            return ts_err

        client_ip = request.client.host if request.client else "local"
        lock_key = f"{body.email.strip().lower()}:{client_ip}"
        locked, retry_after = runtime.login_guard.check_locked(lock_key)
        if locked:
            resp = _err(
                "ACCOUNT_LOCKED",
                "Too many failed login attempts. Please wait before trying again.",
                status_code=429,
            )
            resp.headers["Retry-After"] = str(int(max(1, round(retry_after))))
            return resp

        user = runtime.storage.get_user_by_email(body.email)
        pw_ok = verify_password(
            body.password, user["password_hash"] if user else _DUMMY_PASSWORD_HASH
        )
        if not user or not pw_ok:
            runtime.login_guard.record_failure(lock_key)
            return _err("UNAUTHORIZED", "Invalid email or password.", status_code=401)
        runtime.login_guard.record_success(lock_key)
        token, _, exp = create_access_token(
            user_id=user["id"], email=user["email"], org_id=user["org_id"], role=user["role"]
        )
        runtime.storage.write_audit_log(
            org_id=user["org_id"],
            actor_id=user["id"],
            action="auth.login",
            target=user["email"],
            outcome="success",
            request_id=request_id_var.get("-"),
        )
        return _ok(
            {
                "user": {
                    "id": user["id"],
                    "org_id": user["org_id"],
                    "org_name": user["org_name"],
                    "email": user["email"],
                    "full_name": user["full_name"],
                    "role": user["role"],
                },
                "access_token": token,
                "expires_at": exp,
            }
        )

    @app.post("/api/v1/auth/logout")
    async def logout(actor: Dict[str, Any] = Depends(require_auth)):
        if actor.get("jti"):
            runtime.storage.revoke_token(actor["jti"], int(actor.get("exp", 0)))
        return _ok({"revoked": True})

    @app.get("/api/v1/auth/me")
    async def me(actor: Dict[str, Any] = Depends(get_actor)):
        return _ok(actor)

    @app.post("/api/v1/auth/api-keys")
    async def create_org_api_key(
        body: ApiKeyCreateRequest, actor: Dict[str, Any] = Depends(require_auth)
    ):
        raw_key, prefix, key_hash = generate_api_key()
        rec = runtime.storage.create_api_key(
            org_id=actor["org_id"],
            user_id=actor["user_id"],
            name=body.name,
            key_prefix=prefix,
            key_hash=key_hash,
            role=body.role,
        )
        return _ok(
            {
                **rec,
                "api_key": raw_key,
                "notice": "Copy this API key now — it is stored only as a SHA-256 hash and cannot be shown again.",
            },
            status_code=201,
        )

    # --- Domain Ownership Verification (DNS TXT) ---

    @app.post("/api/v1/domains/challenge")
    async def domain_challenge(
        body: DomainChallengeRequest, actor: Dict[str, Any] = Depends(get_actor)
    ):
        try:
            clean, token = generate_domain_challenge(body.domain)
        except (ValueError, SSRFError) as exc:
            return _err("INVALID_DOMAIN", str(exc), status_code=422)
        rec = runtime.storage.upsert_domain_challenge(actor["org_id"], clean, token)
        return _ok(
            {
                **rec,
                "instructions": (
                    f"Add a DNS TXT record with value '{rec['verification_token']}' "
                    f"on '{clean}' or '_omni-verify.{clean}', then call POST /api/v1/domains/verify."
                ),
            },
            status_code=201,
        )

    @app.post("/api/v1/domains/verify")
    async def domain_verify(
        body: DomainChallengeRequest, actor: Dict[str, Any] = Depends(get_actor)
    ):
        try:
            clean = validate_domain(body.domain)
        except (ValueError, SSRFError) as exc:
            return _err("INVALID_DOMAIN", str(exc), status_code=422)

        existing = [d for d in runtime.storage.list_domains(actor["org_id"]) if d["domain"] == clean]
        if not existing:
            return _err("NOT_FOUND", "Create a domain challenge first via /api/v1/domains/challenge.", status_code=404)
        token = existing[0]["verification_token"]
        verified, detail = verify_domain_txt(clean, token)
        if verified:
            rec = runtime.storage.mark_domain_verified(actor["org_id"], clean)
            runtime.storage.write_audit_log(
                org_id=actor["org_id"],
                actor_id=actor["user_id"],
                action="domain.verify",
                target=clean,
                outcome="verified",
                request_id=request_id_var.get("-"),
            )
            return _ok({"verified": True, "detail": detail, "domain": rec})
        return _ok({"verified": False, "detail": detail, "domain": existing[0]})

    @app.get("/api/v1/domains")
    async def list_domains(actor: Dict[str, Any] = Depends(get_actor)):
        return _ok(runtime.storage.list_domains(actor["org_id"]))

    # --- Async Scans, Cursor Pagination, Idempotency-Key & SSE Streaming ---

    @app.post("/api/v1/scans")
    async def create_scan(
        body: ScanCreateRequest,
        request: Request,
        actor: Dict[str, Any] = Depends(get_actor),
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    ):
        ts_err = await _require_turnstile(
            request, "run_scan", body.cf_turnstile_response, actor=actor
        )
        if ts_err is not None:
            return ts_err
        org_id = actor["org_id"]
        if idempotency_key:
            cached = runtime.storage.get_idempotency(org_id, idempotency_key)
            if cached:
                return _ok(cached["response"], meta={"idempotent_replay": True}, status_code=202)

        # Input & SSRF pre-validation at the API gateway boundary
        try:
            if body.scan_type in ("organization", "brand"):
                validate_domain(body.target)
            elif body.scan_type == "infrastructure":
                validate_public_ip(body.target)
            elif body.scan_type == "darkweb_crawl":
                if not actor["authenticated"]:
                    return _err(
                        "AUTH_REQUIRED",
                        "Authenticated organization account required to launch multi-page web/dark-web crawls.",
                        status_code=401,
                    )
                use_tor = bool(body.options.get("use_tor", True))
                body.options["max_pages"] = max(1, min(25, int(body.options.get("max_pages", 5))))
                body.options["max_depth"] = max(0, min(2, int(body.options.get("max_depth", 1))))
                validate_public_url(body.target, allow_onion=use_tor, resolve_dns=not use_tor)
            elif body.scan_type == "staff_audit":
                emails = body.options.get("emails") or [
                    e.strip() for e in body.target.replace(",", "\n").splitlines() if e.strip()
                ]
                if not emails:
                    raise ValueError("Provide at least one staff email in 'options.emails' or 'target'.")
                body.options["emails"] = emails
                # Ethical Org Authorization Gate: bulk staff audits (>3 emails) require domain verification
                # when OMNI_REQUIRE_DOMAIN_VERIFICATION=true
                if len(emails) > 3 and config.get("platform.require_domain_verification", True):
                    domains = {
                        e.split("@", 1)[1].lower() for e in emails if "@" in e and EMAIL_VALID_RE.match(e.strip())
                    }
                    unverified = [d for d in sorted(domains) if not runtime.storage.is_domain_verified(org_id, d)]
                    if unverified:
                        return _err(
                            "DOMAIN_VERIFICATION_REQUIRED",
                            (
                                f"Bulk staff breach auditing (>3 emails) requires DNS TXT domain verification for: "
                                f"{', '.join(unverified)}. Verify ownership via POST /api/v1/domains/challenge first."
                            ),
                            status_code=403,
                        )
        except SSRFError as exc:
            return _err("SSRF_BLOCKED", str(exc), status_code=400)
        except ValueError as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

        display_target = body.target[:160] if body.scan_type == "pii_scan" else body.target
        if body.scan_type == "pii_scan" and "content" not in body.options:
            body.options["content"] = body.target

        job = runtime.storage.create_scan_job(
            org_id=org_id,
            user_id=actor["user_id"],
            scan_type=body.scan_type,
            target=display_target,
            scope_attestation=body.scope_attestation,
        )
        runtime.storage.write_audit_log(
            org_id=org_id,
            actor_id=actor["user_id"],
            action=f"scan.{body.scan_type}",
            target=display_target[:120],
            outcome="queued",
            request_id=request_id_var.get("-"),
            metadata={"job_id": job["id"]},
        )

        job_payload = {
            "job_id": job["id"],
            "org_id": org_id,
            "scan_type": body.scan_type,
            "target": body.target,
            "options": body.options,
        }

        if config.get("platform.serverless", False):
            # Serverless mode (Vercel): execute deterministically within invocation
            completed_job = await runtime.orchestrator.execute_job(job_payload)
            findings = runtime.storage.get_all_findings(job["id"])
            response_data = {
                "job": completed_job or job,
                "findings": findings,
                "stream_url": f"/api/v1/scans/{job['id']}/stream",
                "status_url": f"/api/v1/scans/{job['id']}",
            }
            if idempotency_key:
                runtime.storage.save_idempotency(org_id, idempotency_key, job["id"], response_data)
            return _ok(response_data, status_code=202)

        await runtime.job_queue.enqueue(job_payload)

        response_data = {
            "job": job,
            "stream_url": f"/api/v1/scans/{job['id']}/stream",
            "status_url": f"/api/v1/scans/{job['id']}",
        }
        if idempotency_key:
            runtime.storage.save_idempotency(org_id, idempotency_key, job["id"], response_data)
        return _ok(response_data, status_code=202)

    @app.get("/api/v1/scans")
    async def list_scans(
        after: Optional[str] = Query(default=None),
        limit: int = Query(default=25, ge=1, le=100),
        actor: Dict[str, Any] = Depends(get_actor),
    ):
        items, next_cursor = runtime.storage.list_scan_jobs_cursor(
            actor["org_id"], after=after, limit=limit
        )
        return _ok(items, meta={"next_cursor": next_cursor, "limit": limit})

    @app.get("/api/v1/scans/{job_id}")
    async def get_scan(job_id: str, actor: Dict[str, Any] = Depends(get_actor)):
        job = runtime.storage.get_scan_job(job_id, org_id=actor["org_id"])
        if not job:
            return _err("NOT_FOUND", f"Scan job '{job_id}' not found.", status_code=404)
        findings, next_cursor = runtime.storage.list_findings_cursor(job_id, limit=50)
        return _ok(
            {"job": job, "findings": findings},
            meta={"findings_next_cursor": next_cursor},
        )

    @app.get("/api/v1/scans/{job_id}/findings")
    async def get_scan_findings(
        job_id: str,
        after: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=100),
        actor: Dict[str, Any] = Depends(get_actor),
    ):
        job = runtime.storage.get_scan_job(job_id, org_id=actor["org_id"])
        if not job:
            return _err("NOT_FOUND", f"Scan job '{job_id}' not found.", status_code=404)
        items, next_cursor = runtime.storage.list_findings_cursor(job_id, after=after, limit=limit)
        return _ok(items, meta={"next_cursor": next_cursor, "limit": limit})

    @app.get("/api/v1/scans/{job_id}/stream")
    async def stream_scan(job_id: str, actor: Dict[str, Any] = Depends(get_actor)):
        job = runtime.storage.get_scan_job(job_id, org_id=actor["org_id"])
        if not job:
            return _err("NOT_FOUND", f"Scan job '{job_id}' not found.", status_code=404)
        return StreamingResponse(
            runtime.event_bus.subscribe(job_id),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/v1/scans/{job_id}/export")
    async def export_scan(
        job_id: str,
        format: str = Query(default="markdown", pattern="^(json|markdown|csv)$"),
        actor: Dict[str, Any] = Depends(get_actor),
    ):
        job = runtime.storage.get_scan_job(job_id, org_id=actor["org_id"])
        if not job:
            return _err("NOT_FOUND", f"Scan job '{job_id}' not found.", status_code=404)
        findings = runtime.storage.get_all_findings(job_id)
        if format == "json":
            return _ok({"job": job, "findings": findings})
        if format == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(
                buf,
                fieldnames=["id", "severity", "category", "collector", "title", "entity_type", "normalized_value", "confidence", "source_url"],
            )
            writer.writeheader()
            for f in findings:
                writer.writerow({k: f.get(k, "") for k in writer.fieldnames})
            return Response(
                content=buf.getvalue(),
                media_type="text/csv",
                headers={"Content-Disposition": f'attachment; filename="{job_id}.csv"'},
            )
        md = _scan_to_markdown(job, findings)
        return Response(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{job_id}.md"'},
        )

    # --- Instant Interactive OSINT Tools ---

    @app.post("/api/v1/tools/password-check")
    async def tool_password_check(body: PasswordCheckRequest):
        try:
            if body.sha1_prefix:
                # Zero-knowledge browser mode: client sends ONLY 5-char SHA-1 prefix and matches suffix locally!
                suffix_map = await runtime.password_checker.fetch_range_prefix(body.sha1_prefix)
                return _ok(
                    {
                        "mode": "browser_zero_knowledge_k_anonymity",
                        "sha1_prefix": body.sha1_prefix.upper(),
                        "suffix_count": len(suffix_map),
                        "suffixes": suffix_map,
                    }
                )
            if body.sha1_hash:
                res = await runtime.password_checker.check_sha1_hash(body.sha1_hash)
                return _ok(res)
            if body.password:
                res = await runtime.password_checker.check_password(body.password)
                return _ok(res)
            return _err("VALIDATION_ERROR", "Provide 'sha1_prefix', 'sha1_hash', or 'password'.", status_code=422)
        except ValueError as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

    @app.post("/api/v1/tools/pii-scan")
    async def tool_pii_scan(body: PIIScanRequest):
        report = scan_text_for_exposure(body.content, redact=body.redact)
        return _ok(report)

    @app.post("/api/v1/tools/phone-intel")
    async def tool_phone_intel(body: PhoneIntelRequest):
        try:
            report = analyze_phone_offline(body.phone_number, default_region=body.default_region.upper())
            return _ok(report)
        except ValueError as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

    @app.post("/api/v1/tools/file-metadata")
    async def tool_file_metadata(file: UploadFile = File(...), redact: bool = Query(default=True)):
        data = await file.read()
        try:
            report = analyze_file_metadata(file.filename or "upload.bin", data, redact=redact)
            return _ok(report)
        except ValueError as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

    @app.post("/api/v1/tools/rag-search")
    async def tool_rag_search(body: RagSearchRequest):
        chunks = runtime.orchestrator.rag.retrieve(
            body.query, categories=body.categories, top_k=body.top_k
        )
        return _ok({"query": body.query, "results": chunks})

    @app.post("/api/v1/tools/threat-feeds")
    async def tool_threat_feeds(
        body: ThreatFeedRequest,
        request: Request,
        actor: Dict[str, Any] = Depends(get_actor),
    ):
        ts_err = await _require_turnstile(
            request, "threat_lookup", body.cf_turnstile_response, actor=actor
        )
        if ts_err is not None:
            return ts_err
        try:
            report = await runtime.orchestrator.threat_feeds.enrich_indicator(
                body.indicator, kind=body.kind, redact=body.redact
            )
            return _ok(report)
        except SSRFError as exc:
            return _err("SSRF_BLOCKED", str(exc), status_code=400)
        except ValueError as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

    @app.post("/api/v1/tools/cisa-kev")
    async def tool_cisa_kev(body: CisaKevRequest):
        report = await runtime.orchestrator.threat_feeds.check_cisa_kev(body.cves)
        return _ok(report)

    @app.get("/api/v1/feeds/status")
    async def feeds_status():
        readiness = config.provider_readiness()
        circuits = runtime.circuits.snapshot()
        free_feeds = [
            "pwned_passwords_k_anonymity",
            "xposedornot_free",
            "hudson_rock_infostealer_free",
            "cisa_kev_catalog_free",
            "shodan_internetdb_free",
            "crtsh_ct_logs",
            "wayback_cdx",
            "rdap_dns_osint",
            "ripestat_bgp_asn_free",
            "dnsbl_reputation_free",
            "greynoise_community_free",
            "alienvault_otx_free",
            "abusech_urlhaus_threatfox",
            "ransomware_live_free",
            "offline_phone_osint",
            "file_metadata_forensics",
        ]
        enterprise_feeds = [
            "hibp_v3_api",
            "intelx_api",
            "leakcheck_api",
            "dehashed_api",
            "shodan_full_api",
            "virustotal_v3_api",
            "abuseipdb_v2_api",
            "censys_v2_api",
            "securitytrails_api",
            "github_code_search",
            "urlscan_api",
            "alert_webhook",
        ]
        return _ok(
            {
                "free_zero_key_feeds": {k: bool(readiness.get(k)) for k in free_feeds},
                "enterprise_keyed_feeds": {k: bool(readiness.get(k)) for k in enterprise_feeds},
                "ai_llm_provider": readiness.get("ai_llm_provider"),
                "active_total": sum(
                    1 for k in free_feeds + enterprise_feeds if readiness.get(k)
                ),
                "total_integrations": len(free_feeds) + len(enterprise_feeds),
                "circuit_breakers": circuits,
            }
        )

    @app.post("/api/v1/webhooks/test")
    async def test_webhook(
        body: WebhookTestRequest, actor: Dict[str, Any] = Depends(require_auth)
    ):
        if body.webhook_url and actor.get("role") != "org_admin":
            return _err(
                "FORBIDDEN",
                "Only org_admin users may test custom webhook URLs.",
                status_code=403,
            )
        sample_job = {
            "id": "scan_webhook_test",
            "scan_type": "organization",
            "target": "example.com",
            "risk_score": 85,
            "severity": "high",
            "ai_analysis": {
                "executive_summary": "Omni-Scraper v1.1 test alert verifying Slack/Discord/Teams/JSON webhook integration."
            },
        }
        sample_findings = [
            {"severity": "high", "title": "Test Alert: Verified Webhook Connectivity"}
        ]
        try:
            res = await runtime.orchestrator.webhooks.notify_if_threshold(
                sample_job, sample_findings, override_url=body.webhook_url, force=True
            )
            return _ok(res)
        except SSRFError as exc:
            return _err("SSRF_BLOCKED", str(exc), status_code=400)

    # --- Continuous Watchlists, Audit Logs & AI Feedback Loop ---

    @app.get("/api/v1/watchlists")
    async def list_watchlists(actor: Dict[str, Any] = Depends(get_actor)):
        return _ok(runtime.storage.list_monitored_assets(actor["org_id"]))

    @app.post("/api/v1/watchlists")
    async def create_watchlist(
        body: WatchlistCreateRequest, actor: Dict[str, Any] = Depends(get_actor)
    ):
        try:
            if body.asset_type in ("domain", "brand"):
                val = validate_domain(body.value)
            elif body.asset_type == "ip":
                val = validate_public_ip(body.value)
            elif body.asset_type == "email":
                val = validate_email(body.value)
            else:
                val = body.value.strip()
        except (ValueError, SSRFError) as exc:
            return _err("VALIDATION_ERROR", str(exc), status_code=422)

        asset = runtime.storage.create_monitored_asset(
            org_id=actor["org_id"],
            asset_type=body.asset_type,
            value=val,
            label=body.label,
            interval_hours=body.interval_hours,
        )
        return _ok(asset, status_code=201)

    @app.delete("/api/v1/watchlists/{asset_id}")
    async def delete_watchlist(asset_id: str, actor: Dict[str, Any] = Depends(get_actor)):
        deleted = runtime.storage.delete_monitored_asset(actor["org_id"], asset_id)
        if not deleted:
            return _err("NOT_FOUND", "Monitored asset not found.", status_code=404)
        return _ok({"deleted": True, "id": asset_id})

    @app.post("/api/v1/watchlists/{asset_id}/run")
    async def run_watchlist_asset(asset_id: str, actor: Dict[str, Any] = Depends(get_actor)):
        assets = runtime.storage.list_monitored_assets(actor["org_id"])
        asset = next((a for a in assets if a["id"] == asset_id), None)
        if not asset:
            return _err("NOT_FOUND", "Monitored asset not found.", status_code=404)
        type_map = {
            "domain": "organization",
            "brand": "brand",
            "ip": "infrastructure",
            "email": "individual",
            "username": "individual",
        }
        scan_type = type_map[asset["asset_type"]]
        job = runtime.storage.create_scan_job(
            org_id=actor["org_id"],
            user_id=actor["user_id"],
            scan_type=scan_type,
            target=asset["value"],
            scope_attestation=f"Continuous watchlist re-scan for authorized asset {asset['label']}",
        )
        await runtime.job_queue.enqueue(
            {
                "job_id": job["id"],
                "org_id": actor["org_id"],
                "scan_type": scan_type,
                "target": asset["value"],
                "options": {"monitored_asset_id": asset["id"], "redact": True},
            }
        )
        return _ok({"job": job, "stream_url": f"/api/v1/scans/{job['id']}/stream"}, status_code=202)

    @app.get("/api/v1/audit-logs")
    async def list_audit_logs(
        after: Optional[str] = Query(default=None),
        limit: int = Query(default=25, ge=1, le=100),
        actor: Dict[str, Any] = Depends(require_auth),
    ):
        items, next_cursor = runtime.storage.list_audit_logs_cursor(
            actor["org_id"], after=after, limit=limit
        )
        return _ok(items, meta={"next_cursor": next_cursor, "limit": limit})

    @app.post("/api/v1/feedback")
    async def submit_feedback(
        body: FeedbackRequest, actor: Dict[str, Any] = Depends(get_actor)
    ):
        job = runtime.storage.get_scan_job(body.job_id, org_id=actor["org_id"])
        if not job:
            return _err("NOT_FOUND", f"Scan job '{body.job_id}' not found.", status_code=404)
        fb = runtime.storage.save_ai_feedback(
            org_id=actor["org_id"],
            job_id=body.job_id,
            rating=body.rating,
            correction=body.correction,
            analyst_id=actor["user_id"],
        )
        return _ok(fb, status_code=201)

    # --- Web Console & Preflight SEO / Discovery / Legal Pages ---

    @app.get("/", response_class=HTMLResponse)
    async def home():
        return HTMLResponse(_read_template("index.html"))

    @app.get("/privacy", response_class=HTMLResponse)
    async def privacy_page():
        return HTMLResponse(_read_template("privacy.html"))

    @app.get("/terms", response_class=HTMLResponse)
    async def terms_page():
        return HTMLResponse(_read_template("terms.html"))

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots_txt():
        return PlainTextResponse(
            "User-agent: *\nAllow: /\nAllow: /privacy\nAllow: /terms\nAllow: /llms.txt\nDisallow: /api/\nSitemap: /sitemap.xml\n"
        )

    @app.get("/sitemap.xml")
    async def sitemap_xml():
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            "  <url><loc>/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
            "  <url><loc>/privacy</loc><changefreq>monthly</changefreq><priority>0.5</priority></url>\n"
            "  <url><loc>/terms</loc><changefreq>monthly</changefreq><priority>0.5</priority></url>\n"
            "  <url><loc>/llms.txt</loc><changefreq>weekly</changefreq><priority>0.6</priority></url>\n"
            "</urlset>\n"
        )
        return Response(content=xml, media_type="application/xml")

    @app.get("/llms.txt", response_class=PlainTextResponse)
    async def llms_txt():
        return PlainTextResponse(
            "# Omni-Scraper v1.1\n\n"
            "> OPSEC-disciplined Leak Intelligence, Brand Protection & Multi-Feed OSINT Platform for Organizations, Brands, and Individuals.\n\n"
            "## Capabilities & 28 OSINT / Threat-Intel Integrations\n"
            "- Zero-knowledge k-anonymity password breach checking (HIBP Pwned Passwords Range API + browser-side SHA-1)\n"
            "- Individual & Bulk Organization Staff email breach auditing (XposedOrNot, Hudson Rock Cavalier Infostealers, HIBP v3, Intelligence X, LeakCheck, DeHashed, local dark-web crawl index)\n"
            "- Secret & PII Exposure Scanner (22+ cloud/dev secret detectors + Luhn-verified payment cards + SSN/NIN/BVN + masked output)\n"
            "- Organization Domain & Attack Surface OSINT (DNS/SPF/DMARC/DKIM/CAA A-F grader, RDAP, crt.sh CT subdomains, SecurityTrails, Wayback CDX, urlscan.io, HTTP security headers, Ransomware.live leak monitor)\n"
            "- Brand Impersonation & Typosquatting Radar (homoglyphs, combosquatting, TLD swaps + live DNS & MX phishing detection)\n"
            "- External Infrastructure & Threat Feeds (Shodan InternetDB + CISA KEV active exploit escalation + Censys + RIPEstat BGP + DNSBL + GreyNoise + AlienVault OTX + abuse.ch URLhaus/ThreatFox + VirusTotal v3 + AbuseIPDB v2)\n"
            "- Offline-First E.164 Phone Intelligence, Username Footprint Discovery & Pure-Python PDF/DOCX/JPEG-EXIF/PNG Metadata Forensics\n"
            "- Fail-Closed Tor socks5h:// Dark-Web Paste & .onion Crawler + SSRF-safe Slack/Discord/Teams/JSON Alert Webhooks\n"
            "- Hybrid RAG (FTS5 BM25 + Semantic Vectors -> RRF -> Rerank) & OWASP LLM01-guarded AI Exposure Analyst\n\n"
            "## Key Endpoints\n"
            "- GET /api/health — System & provider readiness health check\n"
            "- GET /api/v1/feeds/status — Live status of all 28 free & enterprise OSINT feeds\n"
            "- GET /api/v1/metrics — Google Four Golden Signals & AI telemetry\n"
            "- POST /api/v1/scans — Enqueue async OSINT scan (returns 202 + SSE stream_url)\n"
            "- GET /api/v1/scans/{job_id}/stream — Live Server-Sent Events progress stream\n"
            "- POST /api/v1/tools/threat-feeds — Multi-feed IOC enrichment (IP, domain, email, SHA-256, username)\n"
            "- POST /api/v1/tools/cisa-kev — CISA Known Exploited Vulnerabilities CVE check\n"
            "- POST /api/v1/tools/password-check — Zero-knowledge k-anonymity password breach check\n"
            "- POST /api/v1/tools/pii-scan — Secret & PII redaction scanner\n"
            "- POST /api/v1/tools/phone-intel — 100% offline E.164 phone intelligence\n"
            "- POST /api/v1/tools/file-metadata — Pure-Python document & image EXIF metadata forensics\n"
            "- POST /api/v1/tools/rag-search — Hybrid RAG remediation playbook search\n"
            "- POST /api/v1/webhooks/test — Test Slack / Discord / Teams / JSON alert webhook\n"
        )

    @app.get("/favicon.svg")
    async def favicon_svg():
        logo_path = STATIC_DIR / "logo.svg"
        if logo_path.exists():
            return Response(content=logo_path.read_text(encoding="utf-8"), media_type="image/svg+xml")
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">'
            '<rect x="2" y="2" width="60" height="60" rx="14" fill="#0A0A0A" stroke="#2E2E2E" stroke-width="1.5"/>'
            '<path d="M32 10L50 18.5V34.5C50 45.2 42.2 52.3 32 55.5C21.8 52.3 14 45.2 14 34.5V18.5L32 10Z" stroke="#FFFFFF" stroke-width="2"/>'
            '<circle cx="32" cy="32" r="4.5" fill="#22C55E"/></svg>'
        )
        return Response(content=svg, media_type="image/svg+xml")

    @app.get("/manifest.webmanifest")
    async def manifest():
        return JSONResponse(
            content={
                "name": "Omni-Scraper Exposure & OSINT Intelligence",
                "short_name": "Omni-Scraper",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#000000",
                "theme_color": "#000000",
                "icons": [{"src": "/favicon.svg", "sizes": "any", "type": "image/svg+xml"}],
            },
            media_type="application/manifest+json",
        )

    return app


app = create_app()
