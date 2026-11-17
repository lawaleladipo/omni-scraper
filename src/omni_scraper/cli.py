import asyncio
import sys
from pathlib import Path

import click

from .config.settings import config
from .core.tor_manager import TorConnectionError
from .modules.async_scraper import AsyncScraper
from .modules.async_web_crawler import AsyncWebCrawler
from .modules.breach_checker import BreachChecker
from .modules.shodan_lookup import ShodanLookup
from .utils.logger import setup_logger
from .utils.output_handler import OutputHandler

logger = setup_logger(__name__)
output_handler = OutputHandler()


class CompatGroup(click.Group):
    """Click Group with parse_args helper for backward compatibility with unit tests."""

    def parse_args(self, ctx_or_args, args=None):
        if isinstance(ctx_or_args, click.Context):
            return super().parse_args(ctx_or_args, args)
        ctx = self.make_context("omni-scraper", list(ctx_or_args))
        return ctx


@click.group(cls=CompatGroup)
def cli():
    """Omni-Scraper — OPSEC-disciplined async OSINT & leak-hunting CLI."""
    pass


@cli.command("crawl")
@click.argument("seeds", nargs=-1)
@click.option("-d", "--max-depth", "max_depth", type=int, default=None)
@click.option("-m", "--max-pages", "max_pages", type=int, default=None)
@click.option("-c", "--concurrency", type=int, default=None)
@click.option("--no-tor", is_flag=True, help="Crawl directly over clearnet instead of Tor socks5h")
@click.option("--redact", is_flag=True, help="Mask discovered emails and secrets before saving")
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "csv"]))
def crawl_cmd(seeds, max_depth, max_pages, concurrency, no_tor, redact, fmt):
    """Crawl seed URLs with bounded concurrency, content-hash dedup, and leak scanning."""
    if not seeds:
        seeds = tuple(config.get("crawler.seeds", []))
        if not seeds:
            click.echo("No seeds provided. Example: omni-scraper crawl http://example.onion")
            sys.exit(2)
    seeds = list(seeds)
    click.echo(f"[+] Crawling seeds: {seeds} (tor={not no_tor}, redact={redact})")
    crawler = AsyncWebCrawler(
        seeds=seeds,
        concurrency=concurrency,
        max_depth=max_depth,
        max_pages=max_pages,
        use_tor=not no_tor,
        redact_pii=redact or None,
    )
    try:
        results = asyncio.run(crawler.run())
        output_handler.format = fmt
        out_path = output_handler.save("crawl_results", results)
        click.echo(f"[+] Indexed {len(results)} unique pages -> {out_path}")
    except TorConnectionError as te:
        click.echo(f"[-] OPSEC Stop: {te}")
        sys.exit(1)
    except Exception as e:
        logger.exception(f"Crawl failed: {e}")
        click.echo(f"[-] Failed: {e}")
        sys.exit(1)


@cli.command("scrape")
@click.argument("url")
@click.option("-s", "--save-html", is_flag=True)
@click.option("--no-tor", is_flag=True, help="Scrape directly over clearnet instead of Tor socks5h")
@click.option("--redact", is_flag=True, help="Mask discovered emails and secrets before saving")
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "csv"]))
def scrape_cmd(url, save_html, no_tor, redact, fmt):
    """Scrape a single URL and extract emails, leaked secret indicators, and links."""
    click.echo(f"[+] Scraping {url} (tor={not no_tor}, redact={redact})")
    scraper = AsyncScraper(use_tor=not no_tor, redact_pii=redact or None)
    html_path = None
    if save_html:
        safe_name = url.replace("://", "_").replace("/", "_")
        html_path = (
            Path(config.get("output.directory", "data/outputs")) / f"{safe_name}.html"
        )
        html_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = asyncio.run(
            scraper.scrape(
                url,
                save_html=save_html,
                html_path=str(html_path) if html_path else None,
            )
        )
        output_handler.format = fmt
        out_path = output_handler.save("scrape_result", [result] if fmt == "csv" else result)
        click.echo(f"[+] Saved to {out_path}")
    except TorConnectionError as te:
        click.echo(f"[-] OPSEC Stop: {te}")
        sys.exit(1)
    except Exception as e:
        logger.exception(f"Scrape failed: {e}")
        click.echo(f"[-] Failed: {e}")
        sys.exit(1)


@cli.command("breach-check")
@click.argument("email")
@click.option("--redact", is_flag=True, help="Mask queried email in saved output")
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "csv"]))
def breach_cmd(email, redact, fmt):
    """Check an email or domain indicator against Intelligence X leak records."""
    click.echo(f"[+] Checking Intelligence X for {email}")
    try:
        bc = BreachChecker()
        data = bc.check_email(email, redact=redact)
        output_handler.format = fmt
        payload = data if fmt == "csv" else {email: data}
        out_path = output_handler.save("intelx_results", payload)
        click.echo(f"[+] Saved {len(data)} leak records to {out_path}")
    except Exception as e:
        logger.exception(f"Intelligence X check failed: {e}")
        click.echo(f"[-] Failed: {e}")
        sys.exit(1)


@cli.command("shodan-search")
@click.argument("query")
@click.option("-l", "--limit", type=int, default=10)
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "csv"]))
def shodan_search_cmd(query, limit, fmt):
    """Search Shodan for exposed hosts matching query (requires SHODAN_API_KEY)."""
    click.echo(f"[+] Running Shodan search: {query}")
    try:
        s = ShodanLookup()
        results = s.host_search(query, limit=limit)
        output_handler.format = fmt
        out_path = output_handler.save("shodan_search", results)
        click.echo(f"[+] Saved {len(results)} matches to {out_path}")
    except Exception as e:
        logger.exception(f"Shodan search failed: {e}")
        click.echo(f"[-] Failed: {e}")
        sys.exit(1)


@cli.command("shodan-host")
@click.argument("ip")
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "csv"]))
def shodan_host_cmd(ip, fmt):
    """Get Shodan host exposure details and CVEs for an IP (requires SHODAN_API_KEY)."""
    click.echo(f"[+] Shodan host lookup: {ip}")
    try:
        s = ShodanLookup()
        info = s.host_lookup(ip)
        output_handler.format = fmt
        out_path = output_handler.save("shodan_host", [info] if fmt == "csv" else info)
        click.echo(f"[+] Saved to {out_path}")
    except Exception as e:
        logger.exception(f"Shodan host failed: {e}")
        click.echo(f"[-] Failed: {e}")
        sys.exit(1)


def create_parser():
    return cli


if __name__ == "__main__":
    cli()
