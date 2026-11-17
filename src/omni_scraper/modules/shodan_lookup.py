from typing import Optional
import shodan

from ..config.settings import config
from ..utils.logger import setup_logger

logger = setup_logger(__name__)


class ShodanLookup:
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key if api_key is not None else config.get("shodan.api_key")
        self.client = shodan.Shodan(self.api_key) if self.api_key else None

    def _require_client(self) -> shodan.Shodan:
        if not self.client:
            api_key = config.get("shodan.api_key")
            if not api_key:
                raise ValueError(
                    "SHODAN_API_KEY not configured. Set SHODAN_API_KEY in .env or config/default.yaml"
                )
            self.api_key = api_key
            self.client = shodan.Shodan(api_key)
        return self.client

    def host_search(self, query: str, limit: int = 10):
        """Run a Shodan search query and return normalized host exposure summaries."""
        client = self._require_client()
        results = []
        try:
            res = client.search(query, limit=limit)
            for match in res.get("matches", []):
                results.append(
                    {
                        "ip_str": match.get("ip_str"),
                        "port": match.get("port"),
                        "org": match.get("org"),
                        "asn": match.get("asn"),
                        "vulns": sorted((match.get("vulns") or {}).keys()),
                        "data": (match.get("data") or "")[:500],
                    }
                )
            logger.info(f"Shodan: query={query} results={len(results)}")
            return results
        except Exception as e:
            logger.exception(f"Shodan search failed: {e}")
            raise

    def host_lookup(self, ip: str):
        """Get detailed Shodan host exposure info including open ports and CVEs."""
        client = self._require_client()
        try:
            info = client.host(ip)
            logger.info(f"Shodan host lookup: {ip}")
            return info
        except Exception as e:
            logger.exception(f"Shodan lookup failed for {ip}: {e}")
            raise
