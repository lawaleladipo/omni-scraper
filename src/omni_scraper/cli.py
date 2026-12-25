import asyncio
import json
from pathlib import Path
import sys

import click
import uvicorn

from .config.settings import config
from .core.storage import Storage
from .core.tor_manager import TorConnectionError
from .modules.async_scraper import AsyncScraper
from .modules.async_web_crawler import AsyncWebCrawler
from .modules.brand_radar import BrandRadar
from .modules.breach_checker import BreachChecker
from .modules.domain_osint import DomainOSINTCollector
from .modules.identity_osint import (
    UsernameFootprintCollector,
    analyze_file_metadata,
    analyze_phone_offline,
)
from .modules.infra_osint import InfraOSINTCollector
from .modules.leak_intelligence import LeakIntelligenceEngine
from .modules.password_exposure import PasswordExposureChecker
from .modules.pii_secret_scanner import scan_text_for_exposure
from .modules.shodan_lookup import ShodanLookup
from .modules.threat_feeds import ThreatFeedsEngine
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
    """Omni-Scraper v1.0 — Leak Intelligence, Brand Protection & OSINT Platform."""
    pass


# --- v1.0 Platform & OSINT Commands ---

@cli.command("serve")
@click.option("--host", default=None, help="Bind host (defaults to 127.0.0.1)")
@click.option("--port", type=int, default=None, help="Bind port (defaults to 8000)")
@click.option("--reload", is_flag=True, help="Enable dev auto-reload")
def serve_cmd(host, port, reload):
    """Launch the Omni-Scraper Web Console, REST API v1 & live SSE server."""
    bind_host = host or config.get("platform.host", "127.0.0.1")
    bind_port = int(port or config.get("platform.port", 8000))
    click.echo(f"[+] Starting Omni-Scraper v1.0 on http://{bind_host}:{bind_port}")
    uvicorn.run(
        "omni_scraper.api.app:app",
        host=bind_host,
        port=bind_port,
        reload=reload,
        timeout_graceful_shutdown=10,
    )


@cli.command("check-password")
def check_password_cmd():
    """Zero-knowledge k-anonymity password breach check (reads password hidden from shell history)."""
    pw = click.prompt("Enter password to check (k-anonymity SHA-1 prefix only)", hide_input=True)
    checker = PasswordExposureChecker()
    res = asyncio.run(checker.check_password(pw))
    click.echo(json.dumps(res, indent=2))


@cli.command("email-leak")
@click.argument("email")
@click.option("--redact/--no-redact", default=True, help="Mask email in output")
@click.option("--save", is_flag=True, help="Persist report to data/outputs/")
def email_leak_cmd(email, redact, save):
    """Multi-source email breach check (XposedOrNot, HIBP v3, IntelX, local crawl index, Gravatar)."""
    engine = LeakIntelligenceEngine(storage=Storage())
    res = asyncio.run(engine.check_email_exposure(email, redact=redact))
    if save:
        path = output_handler.save("email_leak", res)
        click.echo(f"[+] Saved to {path}")
    click.echo(json.dumps(res, indent=2))


@cli.command("staff-audit")
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--redact/--no-redact", default=True)
def staff_audit_cmd(file_path, redact):
    """Bulk organization staff email breach audit from a CSV or newline-delimited file."""
    raw = Path(file_path).read_text(encoding="utf-8", errors="ignore")
    emails = [line.strip() for line in raw.replace(",", "\n").splitlines() if "@" in line]
    engine = LeakIntelligenceEngine(storage=Storage())
    res = asyncio.run(engine.audit_staff_emails(emails, redact=redact))
    out_path = output_handler.save("staff_audit", res)
    click.echo(f"[+] Audited {res['total_checked']} staff emails -> {res['exposed_count']} exposed -> {out_path}")


@cli.command("domain-osint")
@click.argument("domain")
@click.option("--save", is_flag=True)
def domain_osint_cmd(domain, save):
    """Run full passive organization domain OSINT (DNS/SPF/DMARC/CAA, RDAP, crt.sh, Wayback, urlscan, headers)."""
    collector = DomainOSINTCollector()
    res = asyncio.run(collector.full_domain_osint(domain))
    if save:
        path = output_handler.save("domain_osint", res)
        click.echo(f"[+] Saved to {path}")
    click.echo(json.dumps(res, indent=2))


@cli.command("brand-radar")
@click.argument("domain")
@click.option("-n", "--max-candidates", type=int, default=35)
def brand_radar_cmd(domain, max_candidates):
    """Detect active typosquatting, homoglyph, and phishing-ready MX lookalike domains."""
    radar = BrandRadar()
    res = asyncio.run(radar.scan_brand(domain, max_candidates=max_candidates))
    click.echo(json.dumps(res, indent=2))


@cli.command("ip-osint")
@click.argument("ip")
def ip_osint_cmd(ip):
    """Inspect external public IP exposure (Shodan InternetDB free + CVEs + RDAP + PTR)."""
    collector = InfraOSINTCollector()
    res = asyncio.run(collector.inspect_ip(ip))
    click.echo(json.dumps(res, indent=2))


@cli.command("phone-intel")
@click.argument("phone")
@click.option("--region", default="NG", help="Default ISO-2 region when E.164 '+' is omitted")
def phone_intel_cmd(phone, region):
    """100% offline E.164 phone intelligence (country, original carrier, VoIP classification, timezone)."""
    res = analyze_phone_offline(phone, default_region=region.upper())
    click.echo(json.dumps(res, indent=2))


@cli.command("username-osint")
@click.argument("username")
def username_osint_cmd(username):
    """Discover public developer & social footprint for a handle (unverified leads)."""
    collector = UsernameFootprintCollector()
    res = asyncio.run(collector.discover(username))
    click.echo(json.dumps(res, indent=2))


@cli.command("pii-scan")
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--redact/--no-redact", default=True)
def pii_scan_cmd(file_path, redact):
    """Scan a file or paste for 22+ cloud/dev secrets, Luhn payment cards, SSN/NIN/BVN, and PII."""
    text = Path(file_path).read_text(encoding="utf-8", errors="ignore")
    res = scan_text_for_exposure(text, redact=redact)
    click.echo(json.dumps(res, indent=2))


@cli.command("file-meta")
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--redact/--no-redact", default=True)
def file_meta_cmd(file_path, redact):
    """Extract MD5/SHA1/SHA256, EXIF/GPS/PDF/OOXML/PNG metadata, and embedded secrets from a file."""
    p = Path(file_path)
    res = analyze_file_metadata(p.name, p.read_bytes(), redact=redact)
    click.echo(json.dumps(res, indent=2))


@cli.command("threat-intel")
@click.argument("indicator")
@click.option("--kind", type=click.Choice(["ip", "domain", "email", "sha256", "username"]), default=None)
@click.option("--redact/--no-redact", default=True)
def threat_intel_cmd(indicator, kind, redact):
    """Enrich an IP, domain, email, SHA-256 hash, or username across 12+ OSINT & threat-intel feeds."""
    engine = ThreatFeedsEngine()
    res = asyncio.run(engine.enrich_indicator(indicator, kind=kind, redact=redact))
    click.echo(json.dumps(res, indent=2))


@cli.command("cisa-kev")
@click.argument("cves", nargs=-1, required=True)
def cisa_kev_cmd(cves):
    """Check one or more CVE IDs against the CISA Known Exploited Vulnerabilities catalog."""
    engine = ThreatFeedsEngine()
    res = asyncio.run(engine.check_cisa_kev(list(cves)))
    click.echo(json.dumps(res, indent=2))


@cli.command("feeds-status")
def feeds_status_cmd():
    """Display readiness status for all free zero-key and optional enterprise OSINT integrations."""
    click.echo(json.dumps(config.provider_readiness(), indent=2))


# --- Backward-Compatible v0.4.0 CLI Commands ---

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
        storage=Storage(),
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
