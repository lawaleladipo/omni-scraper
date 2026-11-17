import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from omni_scraper.config.settings import config
from omni_scraper.core.tor_manager import TorManager
from omni_scraper.utils.logger import logger


class SessionManager:
    """
    Manages resilient synchronous HTTP sessions with optional Tor socks5h integration.
    """

    def __init__(self, use_tor: bool = True):
        self.use_tor = use_tor
        self.tor = TorManager() if use_tor else None
        self.session = requests.Session()
        self.timeout = int(config.get("crawler.request_timeout", 30))

        retries = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[500, 502, 503, 504],
            allowed_methods=frozenset(["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]),
        )
        self.session.mount("http://", HTTPAdapter(max_retries=retries))
        self.session.mount("https://", HTTPAdapter(max_retries=retries))

        self.session.headers.update(
            {"User-Agent": config.get("crawler.user_agent") or "OmniScraper/0.4"}
        )

        if use_tor and self.tor:
            socks = self.tor.get_socks_url()
            self.session.proxies.update({"http": socks, "https": socks})
            logger.info(f"Session initialized with Tor SOCKS5h proxy: {socks}")
        else:
            logger.info("Session initialized without Tor proxy.")

    def get_session(self) -> requests.Session:
        return self.session

    def get(self, url: str, **kwargs) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.get(url, **kwargs)
        resp.raise_for_status()
        return resp

    def post(self, url: str, **kwargs) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.post(url, **kwargs)
        resp.raise_for_status()
        return resp
