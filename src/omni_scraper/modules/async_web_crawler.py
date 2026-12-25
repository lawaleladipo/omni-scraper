import asyncio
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
from .pii_secret_scanner import scan_text_for_exposure

logger = setup_logger(__name__)

ALLOWED_CONTENT_TYPES = (
    "text/html",
    "text/plain",
    "application/xhtml+xml",
    "application/json",
    "application/xml",
    "text/xml",
)


class AsyncWebCrawler:
    def __init__(
        self,
        seeds=None,
        concurrency=None,
        max_depth=None,
        max_pages=None,
        use_tor: bool = True,
        redact_pii: Optional[bool] = None,
        max_response_bytes: Optional[int] = None,
        storage=None,
        org_id: str = "org_public",
    ):
        self.cfg = config.get("crawler") or {}
        self.max_depth = int(max_depth if max_depth is not None else self.cfg.get("max_depth", 3))
        self.max_pages = int(max_pages if max_pages is not None else self.cfg.get("max_pages", 100))
        self.timeout = int(self.cfg.get("request_timeout", 30))
        self.delay = float(self.cfg.get("request_delay", 2.0))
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
        self.user_agent = self.cfg.get("user_agent", "OmniScraper-WebCrawler/1.0")
        self.seeds = list(seeds or self.cfg.get("seeds") or [])
        self.visited = set()
        self.seen_content_hashes = set()
        self.results = []
        self.concurrency = int(concurrency or self.cfg.get("concurrency", 4))
        self._stop_flag = asyncio.Event()
        self.use_tor = use_tor
        self.storage = storage
        self.org_id = org_id
        self.tor_manager = TorManager() if use_tor else None
        self.proxy_url = (
            self.tor_manager.get_socks_url()
            if self.tor_manager
            else f"socks5h://127.0.0.1:{config.get('tor.socks_port', 9050)}"
        )

    async def _read_bounded_text(self, resp: aiohttp.ClientResponse) -> Optional[str]:
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if content_type and not any(ct in content_type for ct in ALLOWED_CONTENT_TYPES):
            logger.info(f"Skipping unsupported Content-Type '{content_type}' on {resp.url}")
            return None

        chunks = bytearray()
        async for chunk in resp.content.iter_chunked(65536):
            chunks.extend(chunk)
            if len(chunks) >= self.max_response_bytes:
                logger.warning(
                    f"Truncated {resp.url} at max_response_bytes={self.max_response_bytes}"
                )
                break
        encoding = resp.charset or "utf-8"
        return bytes(chunks).decode(encoding, errors="ignore")

    async def _fetch(self, session: aiohttp.ClientSession, url: str) -> Optional[str]:
        headers = {"User-Agent": self.user_agent}
        try:
            validate_public_url(url, allow_onion=self.use_tor, resolve_dns=not self.use_tor)
            async with session.get(url, headers=headers, timeout=self.timeout, allow_redirects=False) as resp:
                if resp.status == 429 and self.tor_manager:
                    logger.warning(f"HTTP 429 on {url}; requesting Tor circuit rotation")
                    try:
                        await self.tor_manager.renew_identity_async()
                    except Exception:
                        pass
                    return None
                if resp.status != 200:
                    logger.warning(f"{url} -> HTTP {resp.status}")
                    return None
                text = await self._read_bounded_text(resp)
                if text is not None:
                    logger.info(f"Fetched {url} (chars={len(text)})")
                return text
        except Exception as e:
            logger.warning(f"Fetch failed {url}: {e}")
            return None
        finally:
            if self.delay > 0:
                await asyncio.sleep(self.delay)

    def _index_discovered_leaks(self, url: str, content_hash: str, html: str, snippet: str) -> None:
        if not self.storage:
            return
        raw_emails = extract_emails(html, redact=False)
        for email in raw_emails[:50]:
            domain_hint = email.split("@", 1)[1].lower() if "@" in email else ""
            self.storage.index_crawled_leak(
                org_id=self.org_id,
                url=url,
                content_sha256=content_hash,
                indicator_type="email",
                indicator_value=email.lower(),
                domain_hint=domain_hint,
                snippet=snippet[:300],
            )
        masked_leaks = extract_leaks(html, redact=True)
        for kind, vals in masked_leaks.items():
            for val in vals[:20]:
                self.storage.index_crawled_leak(
                    org_id=self.org_id,
                    url=url,
                    content_sha256=content_hash,
                    indicator_type=kind,
                    indicator_value=val,
                    domain_hint="",
                    snippet=snippet[:300],
                )

    async def _worker(self, session: aiohttp.ClientSession, queue: asyncio.Queue):
        while not self._stop_flag.is_set():
            try:
                seed_root, url, depth = await asyncio.wait_for(queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                if queue.empty():
                    break
                continue
            except asyncio.CancelledError:
                break

            try:
                if (
                    url in self.visited
                    or depth > self.max_depth
                    or len(self.visited) >= self.max_pages
                ):
                    continue

                self.visited.add(url)
                html = await self._fetch(session, url)
                if not html:
                    continue

                content_hash = sha256_text(html)
                if content_hash in self.seen_content_hashes:
                    logger.info(f"Skipping duplicate mirror content at {url}")
                    continue
                self.seen_content_hashes.add(content_hash)

                soup = BeautifulSoup(html, "html.parser")
                title = soup.title.string.strip() if soup.title and soup.title.string else ""
                visible_text = soup.get_text(separator=" ", strip=True)
                emails = extract_emails(html, redact=self.redact_pii)
                leaks = extract_leaks(html, redact=self.redact_pii)
                exposure = scan_text_for_exposure(html, redact=self.redact_pii)

                self._index_discovered_leaks(url, content_hash, html, visible_text)

                self.results.append(
                    {
                        "url": url,
                        "title": title,
                        "depth": depth,
                        "content_sha256": content_hash,
                        "emails": emails,
                        "leak_indicators": leaks,
                        "pii_indicators": exposure["pii_indicators"],
                        "risk_score": exposure["risk_score"],
                        "snippet": visible_text[:2000],
                    }
                )

                if depth < self.max_depth and len(self.visited) < self.max_pages:
                    for a in soup.find_all("a", href=True):
                        candidate = normalize_url(url, a["href"])
                        if (
                            candidate
                            and candidate not in self.visited
                            and same_origin_or_onion(seed_root, candidate, use_tor=self.use_tor)
                        ):
                            queue.put_nowait((seed_root, candidate, depth + 1))
            finally:
                queue.task_done()

    async def run(self, seeds=None):
        seeds = list(seeds or self.seeds or [])
        if not seeds:
            logger.error("No seed URLs provided")
            return []
        for s in seeds:
            validate_public_url(s, allow_onion=self.use_tor, resolve_dns=False)
        if self.use_tor and self.tor_manager:
            self.tor_manager.ensure_tor_ready()

        connector = ProxyConnector.from_url(self.proxy_url) if self.use_tor else None
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            queue: asyncio.Queue = asyncio.Queue()
            for s in seeds:
                queue.put_nowait((s, s, 0))
            workers = [
                asyncio.create_task(self._worker(session, queue))
                for _ in range(self.concurrency)
            ]
            await queue.join()
            self._stop_flag.set()
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

        logger.info(
            f"Crawl complete: indexed={len(self.results)} visited={len(self.visited)}"
        )
        return self.results
