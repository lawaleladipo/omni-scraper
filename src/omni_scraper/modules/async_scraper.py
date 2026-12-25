from typing import Optional

import aiohttp
from aiohttp_socks import ProxyConnector
from bs4 import BeautifulSoup

from ..config.settings import config
from ..core.security import validate_public_url
from ..core.tor_manager import TorManager
from ..utils.helpers import (
    extract_emails,
    extract_leaks,
    normalize_url,
    same_origin_or_onion,
    sha256_text,
)
from ..utils.logger import setup_logger
from .async_web_crawler import ALLOWED_CONTENT_TYPES
from .pii_secret_scanner import scan_text_for_exposure

logger = setup_logger(__name__)


class AsyncScraper:
    def __init__(
        self,
        use_tor: bool = True,
        redact_pii: Optional[bool] = None,
        max_response_bytes: Optional[int] = None,
    ):
        self.cfg = config.get("crawler") or {}
        self.timeout = int(self.cfg.get("request_timeout", 30))
        self.delay = float(self.cfg.get("request_delay", 1.0))
        self.max_response_bytes = int(
            max_response_bytes
            if max_response_bytes is not None
            else self.cfg.get("max_response_bytes", 5 * 1024 * 1024)
        )
        self.redact_pii = (
            bool(redact_pii)
            if redact_pii is not None
            else bool(self.cfg.get("redact_pii", False))
        )
        self.user_agent = self.cfg.get("user_agent", "OmniScraper-Scraper/1.0")
        self.use_tor = use_tor
        self.tor_manager = TorManager() if use_tor else None
        self.proxy_url = (
            self.tor_manager.get_socks_url()
            if self.tor_manager
            else f"socks5h://127.0.0.1:{config.get('tor.socks_port', 9050)}"
        )

    async def scrape(self, url: str, save_html: bool = False, html_path: Optional[str] = None):
        validate_public_url(url, allow_onion=self.use_tor, resolve_dns=not self.use_tor)
        if self.use_tor and self.tor_manager:
            self.tor_manager.ensure_tor_ready()

        connector = ProxyConnector.from_url(self.proxy_url) if self.use_tor else None
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        headers = {"User-Agent": self.user_agent}
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            try:
                async with session.get(url, headers=headers, allow_redirects=False) as resp:
                    if resp.status != 200:
                        logger.warning(f"Scrape non-200 {url}: {resp.status}")
                        return {
                            "url": url,
                            "status": resp.status,
                            "error": f"Status {resp.status}",
                        }

                    content_type = (resp.headers.get("Content-Type") or "").lower()
                    if content_type and not any(
                        ct in content_type for ct in ALLOWED_CONTENT_TYPES
                    ):
                        return {
                            "url": url,
                            "status": resp.status,
                            "error": f"Unsupported Content-Type: {content_type}",
                        }

                    chunks = bytearray()
                    async for chunk in resp.content.iter_chunked(65536):
                        chunks.extend(chunk)
                        if len(chunks) >= self.max_response_bytes:
                            break
                    html = bytes(chunks).decode(resp.charset or "utf-8", errors="ignore")

                    if save_html and html_path:
                        with open(html_path, "w", encoding="utf-8") as f:
                            f.write(html)

                    soup = BeautifulSoup(html, "html.parser")
                    text = soup.get_text(separator=" ", strip=True)
                    emails = extract_emails(html, redact=self.redact_pii)
                    leaks = extract_leaks(html, redact=self.redact_pii)
                    exposure = scan_text_for_exposure(html, redact=self.redact_pii)
                    links = []
                    for a in soup.find_all("a", href=True):
                        candidate = normalize_url(url, a["href"])
                        if candidate and same_origin_or_onion(
                            url, candidate, use_tor=self.use_tor
                        ):
                            links.append(candidate)

                    return {
                        "url": url,
                        "status": resp.status,
                        "content_sha256": sha256_text(html),
                        "emails": emails,
                        "leak_indicators": leaks,
                        "pii_indicators": exposure["pii_indicators"],
                        "risk_score": exposure["risk_score"],
                        "links": sorted(set(links)),
                        "snippet": text[:5000],
                    }
            except Exception as e:
                logger.exception(f"Scrape failed for {url}: {e}")
                return {"url": url, "status": None, "error": str(e)}
