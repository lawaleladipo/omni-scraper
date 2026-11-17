import time
import requests

from ..config.settings import config
from ..core.session_manager import SessionManager
from ..utils.helpers import mask_secret
from ..utils.logger import setup_logger

logger = setup_logger(__name__)


class BreachChecker:
    def __init__(self, session: SessionManager = None):
        self.config = config.get("intelx") or {}
        self.base_url = self.config.get("base_url", "https://free.intelx.io")
        self.api_key = self.config.get("api_key", "")
        self.rate_limit_delay = float(self.config.get("rate_limit_delay", 1.0))
        self.max_retries = int(self.config.get("max_retries", 3))
        self.session_manager = session or SessionManager(use_tor=False)

    def _headers(self):
        headers = {
            "User-Agent": self.config.get("user_agent", "OmniScraper/0.4"),
            "Accept": "application/json",
        }
        if self.api_key:
            headers["X-Key"] = self.api_key
        else:
            logger.warning(
                "No INTELX_API_KEY configured — free tier limits apply. Set INTELX_API_KEY in .env."
            )
        return headers

    def check_email(self, email: str, redact: bool = False):
        if not email:
            raise ValueError("Email or indicator is required")

        url = f"{self.base_url}/search"
        params = {
            "term": email,
            "buckets": 1,
            "terminate": ["email", "domain"],
            "limit": 10,
            "timeout": 5,
        }

        for attempt in range(1, self.max_retries + 1):
            try:
                resp = self.session_manager.get(
                    url, params=params, headers=self._headers()
                )
                data = resp.json()
                time.sleep(self.rate_limit_delay)
                leaks = data.get("records", [])
                logger.info(f"Intelligence X: {email} -> {len(leaks)} leak records")
                display_email = mask_secret(email) if redact else email
                return [
                    {
                        "email": display_email,
                        "source": leak.get("title"),
                        "date": leak.get("date"),
                        "snippet": (leak.get("content") or "")[:200],
                    }
                    for leak in leaks
                ]
            except requests.exceptions.HTTPError as he:
                status = he.response.status_code if he.response is not None else None
                if status == 404:
                    logger.info(f"No leaks found for {email}")
                    return []
                if status == 429 and attempt < self.max_retries:
                    backoff = self.rate_limit_delay * (2 ** attempt)
                    logger.warning(
                        f"Intelligence X HTTP 429; exponential backoff {backoff:.1f}s "
                        f"(attempt {attempt}/{self.max_retries})"
                    )
                    time.sleep(backoff)
                    continue
                logger.exception(f"Intelligence X HTTP error for {email}: {he}")
                raise
            except Exception as e:
                logger.exception(f"Intelligence X unhandled error for {email}: {e}")
                raise
        return []
