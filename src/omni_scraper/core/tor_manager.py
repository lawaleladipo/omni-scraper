import asyncio
import socket
import time
from stem import Signal
from stem.control import Controller
from omni_scraper.config.settings import config
from omni_scraper.utils.logger import logger


class TorConnectionError(RuntimeError):
    """Raised when Tor SOCKS or ControlPort cannot be reached safely."""


class TorManager:
    """
    Manages Tor identity renewal, SOCKS5h DNS-leak-safe proxy URLs, and async-safe
    circuit rotation with cooldown handling.
    """

    def __init__(self):
        tor_cfg = config.get("tor") or {}
        self.host = tor_cfg.get("host", "127.0.0.1")
        self.control_port = int(tor_cfg.get("control_port", 9051))
        self.socks_port = int(tor_cfg.get("socks_port", 9050))
        self.tor_port = self.socks_port  # Alias preserved for test compatibility
        self.password = tor_cfg.get("password")
        self.retry_count = 0
        self.max_retries = int(tor_cfg.get("max_retries", 3))
        self._async_lock = asyncio.Lock()

    def is_socks_reachable(self, timeout: float = 2.0) -> bool:
        """Check whether the local Tor SOCKS5 listener is accepting connections."""
        try:
            with socket.create_connection((self.host, self.socks_port), timeout=timeout):
                return True
        except OSError:
            return False

    def ensure_tor_ready(self, timeout: float = 2.0) -> None:
        """Fail closed rather than leaking traffic over direct clearnet."""
        if not self.is_socks_reachable(timeout=timeout):
            raise TorConnectionError(
                f"Tor SOCKS proxy is not reachable at {self.host}:{self.socks_port}. "
                "Start Tor first (e.g., `tor` or `brew services start tor`) or pass `--no-tor` for clearnet."
            )

    def renew_identity(self) -> bool:
        """
        Send Signal.NEWNYM to Tor ControlPort, honoring Tor's NEWNYM cooldown.
        """
        try:
            with Controller.from_port(address=self.host, port=self.control_port) as controller:
                if self.password:
                    controller.authenticate(password=self.password)
                else:
                    controller.authenticate()
                if hasattr(controller, "is_newnym_available") and not controller.is_newnym_available():
                    wait_sec = min(float(controller.get_newnym_wait()), 10.0)
                    logger.info(f"Waiting {wait_sec:.1f}s for Tor NEWNYM cooldown...")
                    time.sleep(wait_sec)
                controller.signal(Signal.NEWNYM)
                logger.info("Tor circuit renewed successfully via NEWNYM.")
                self.retry_count = 0
                return True
        except Exception as e:
            self.retry_count += 1
            logger.error(
                f"Failed to renew Tor identity (attempt {self.retry_count}/{self.max_retries}): {e}"
            )
            if self.retry_count >= self.max_retries:
                logger.critical("Max retries exceeded for Tor circuit renewal.")
                raise
            return False

    async def renew_identity_async(self) -> bool:
        """Serialize circuit renewals across concurrent async crawler workers."""
        async with self._async_lock:
            return await asyncio.to_thread(self.renew_identity)

    def get_proxies(self):
        """Return HTTP/HTTPS proxy mapping using socks5h:// to prevent local DNS leaks."""
        socks = self.get_socks_url()
        return {"http": socks, "https": socks}

    def get_socks_url(self) -> str:
        """Return SOCKS5h URL so hostname resolution occurs inside the Tor tunnel."""
        return f"socks5h://{self.host}:{self.socks_port}"
