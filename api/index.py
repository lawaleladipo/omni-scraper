"""Vercel Python ASGI entrypoint with rewrite path restoration for Omni-Scraper."""

from pathlib import Path
import sys
from urllib.parse import parse_qsl, urlencode

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from omni_scraper.api.app import app as _fastapi_app  # noqa: E402


class VercelPathRestoreASGI:
    """
    Restores the original request path when Vercel rewrites `/(.*)` -> `/api/index?__omni_path=/$1`,
    preserving all original query parameters and mapping bare `/api/index` cleanly to `/`.
    """

    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path", "/")
            raw_qs = scope.get("query_string", b"").decode("latin-1")
            params = parse_qsl(raw_qs, keep_blank_values=True)
            restored_path = None
            kept_params = []
            for k, v in params:
                if k == "__omni_path" and restored_path is None:
                    restored_path = v or "/"
                else:
                    kept_params.append((k, v))

            if restored_path is not None:
                if not restored_path.startswith("/"):
                    restored_path = "/" + restored_path
                scope = dict(scope)
                scope["path"] = restored_path
                scope["raw_path"] = restored_path.encode("utf-8")
                scope["query_string"] = urlencode(kept_params).encode("latin-1")
            elif path in ("/api/index", "/api/index.py"):
                scope = dict(scope)
                scope["path"] = "/"
                scope["raw_path"] = b"/"

        await self.asgi_app(scope, receive, send)


app = VercelPathRestoreASGI(_fastapi_app)
