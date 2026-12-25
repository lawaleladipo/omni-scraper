"""Identity & Artifact OSINT: Offline-First Phone Intel, Username Footprint Discovery, and Pure-Python File Metadata Forensics."""

from __future__ import annotations

import asyncio
import hashlib
import io
import re
import struct
from typing import Any, Dict, List, Optional
from urllib.parse import quote
import xml.etree.ElementTree as ET
import zipfile
import zlib

import httpx
import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone as pn_tz

from ..core.resilience import SingleFlightCache
from .pii_secret_scanner import mask_sensitive, scan_text_for_exposure

PHONE_TYPE_LABELS = {
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.VOIP: "VOIP",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
}


def analyze_phone_offline(phone_number: str, default_region: str = "NG") -> Dict[str, Any]:
    """
    100% offline E.164 phone intelligence — ZERO external API calls or phone number leakage!
    Returns country, original carrier, timezone, line type (mobile vs VoIP), and scoped passive pivot links.
    """
    raw = (phone_number or "").strip()
    if not raw:
        raise ValueError("Phone number is required.")
    try:
        parsed = phonenumbers.parse(raw, None if raw.startswith("+") else default_region)
    except phonenumbers.NumberParseException as exc:
        raise ValueError(f"Could not parse phone number {raw!r}: {exc}") from exc

    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    region_code = phonenumbers.region_code_for_number(parsed) or "UNKNOWN"
    location = geocoder.description_for_number(parsed, "en") or "Unknown"
    orig_carrier = carrier.name_for_number(parsed, "en") or "Unknown / Ported"
    timezones = list(pn_tz.time_zones_for_number(parsed))
    num_type = PHONE_TYPE_LABELS.get(phonenumbers.number_type(parsed), "UNKNOWN")
    is_voip = num_type == "VOIP"

    masked = mask_sensitive(e164, "phone_number")
    findings: List[Dict[str, Any]] = []
    if is_voip:
        findings.append(
            {
                "collector": "phone_osint_offline",
                "category": "identity_intel",
                "severity": "medium",
                "title": f"VoIP Number Classification Detected ({region_code})",
                "entity_type": "phone",
                "normalized_value": masked,
                "confidence": "verified",
                "evidence": {
                    "line_type": num_type,
                    "region": region_code,
                    "location": location,
                    "original_carrier": orig_carrier,
                },
            }
        )
    else:
        findings.append(
            {
                "collector": "phone_osint_offline",
                "category": "identity_intel",
                "severity": "info",
                "title": f"Offline Phone Intelligence: {num_type} ({region_code} — {orig_carrier})",
                "entity_type": "phone",
                "normalized_value": masked,
                "confidence": "verified",
                "evidence": {
                    "valid": valid,
                    "line_type": num_type,
                    "region": region_code,
                    "location": location,
                    "original_carrier": orig_carrier,
                    "timezones": timezones,
                },
            }
        )

    return {
        "mode": "100_percent_offline_zero_leakage",
        "e164": e164,
        "masked": masked,
        "international": intl,
        "valid": valid,
        "possible": possible,
        "country_code": parsed.country_code,
        "region": region_code,
        "location": location,
        "original_carrier": orig_carrier,
        "line_type": num_type,
        "is_voip": is_voip,
        "timezones": timezones,
        "scoped_dorks": [
            f'"{e164}" OR "{intl}"',
            f'site:pastebin.com "{e164}"',
            f'site:github.com "{e164}"',
        ],
        "findings": findings,
    }


USERNAME_PLATFORMS = [
    {"name": "GitHub", "url": "https://api.github.com/users/{u}", "profile": "https://github.com/{u}", "mode": "status_200"},
    {"name": "GitLab", "url": "https://gitlab.com/api/v4/users?username={u}", "profile": "https://gitlab.com/{u}", "mode": "json_nonempty_list"},
    {"name": "HackerNews", "url": "https://hacker-news.firebaseio.com/v0/user/{u}.json", "profile": "https://news.ycombinator.com/user?id={u}", "mode": "json_not_null"},
    {"name": "Dev.to", "url": "https://dev.to/api/users/by_username?url={u}", "profile": "https://dev.to/{u}", "mode": "status_200"},
    {"name": "PyPI", "url": "https://pypi.org/user/{u}/", "profile": "https://pypi.org/user/{u}/", "mode": "status_200"},
    {"name": "npm", "url": "https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1", "profile": "https://www.npmjs.com/~{u}", "mode": "npm_objects"},
    {"name": "Keybase", "url": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "profile": "https://keybase.io/{u}", "mode": "keybase"},
    {"name": "DockerHub", "url": "https://hub.docker.com/v2/users/{u}/", "profile": "https://hub.docker.com/u/{u}", "mode": "status_200"},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{u}/about.json", "profile": "https://www.reddit.com/user/{u}", "mode": "status_200"},
    {"name": "Medium", "url": "https://medium.com/@{u}", "profile": "https://medium.com/@{u}", "mode": "status_200"},
    {"name": "Linktree", "url": "https://linktr.ee/{u}", "profile": "https://linktr.ee/{u}", "mode": "status_200"},
]

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,40}$")


class UsernameFootprintCollector:
    """Polite, bounded public username footprint checker with unverified-lead attribution."""

    def __init__(self, cache: Optional[SingleFlightCache] = None):
        self.cache = cache or SingleFlightCache(default_ttl=900)

    async def discover(self, username: str) -> Dict[str, Any]:
        clean = (username or "").strip().lstrip("@")
        if not USERNAME_RE.match(clean):
            raise ValueError(f"Invalid username format: {username!r}")

        cache_key = f"uname:{clean.lower()}"

        async def _load() -> Dict[str, Any]:
            sem = asyncio.Semaphore(6)

            async def _probe(plat: Dict[str, str]) -> Dict[str, Any]:
                url = plat["url"].format(u=quote(clean))
                profile = plat["profile"].format(u=quote(clean))
                async with sem:
                    try:
                        async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
                            resp = await client.get(url, headers={"User-Agent": "OmniScraper/1.0"})
                            if resp.status_code == 429:
                                return {"platform": plat["name"], "status": "rate_limited", "profile_url": profile}
                            mode = plat["mode"]
                            found = False
                            if mode == "status_200":
                                found = resp.status_code == 200
                            elif mode == "json_nonempty_list":
                                found = resp.status_code == 200 and bool(resp.json())
                            elif mode == "json_not_null":
                                found = resp.status_code == 200 and resp.json() is not None
                            elif mode == "npm_objects":
                                found = resp.status_code == 200 and bool((resp.json() or {}).get("objects"))
                            elif mode == "keybase":
                                body = resp.json() if resp.status_code == 200 else {}
                                them = body.get("them") or []
                                found = bool(them and them[0] is not None)
                            return {
                                "platform": plat["name"],
                                "status": "found" if found else "not_found",
                                "profile_url": profile,
                            }
                    except Exception:
                        return {"platform": plat["name"], "status": "unavailable", "profile_url": profile}

            checks = await asyncio.gather(*[_probe(p) for p in USERNAME_PLATFORMS])
            found_profiles = [c for c in checks if c["status"] == "found"]
            findings: List[Dict[str, Any]] = []
            if found_profiles:
                findings.append(
                    {
                        "collector": "username_footprint",
                        "category": "footprint",
                        "severity": "medium" if len(found_profiles) >= 4 else "low",
                        "title": (
                            f"Username '{clean}' Matched on {len(found_profiles)} Public Platform(s) "
                            "(Unverified Leads — Corroborate Identity)"
                        ),
                        "entity_type": "username",
                        "normalized_value": clean,
                        "source_url": found_profiles[0]["profile_url"],
                        "confidence": "possible",
                        "evidence": {
                            "platforms_found": [p["platform"] for p in found_profiles],
                            "profiles": found_profiles,
                            "attribution_notice": "Username reuse across sites is an unverified lead until manually corroborated.",
                        },
                    }
                )
            return {
                "username": clean,
                "platforms_checked": len(checks),
                "matches_count": len(found_profiles),
                "matches": found_profiles,
                "all_checks": checks,
                "attribution_notice": "Treat username matches as unverified leads until corroborated.",
                "findings": findings,
            }

        data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
        out = dict(data)
        out["cache_hit"] = hit
        return out


# --- Pure-Python File / Document / Image Metadata & Embedded Leak Forensics ---

def _detect_mime(filename: str, data: bytes) -> str:
    lower = (filename or "").lower()
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"PK\x03\x04"):
        if lower.endswith(".docx"):
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        if lower.endswith(".xlsx"):
            return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        if lower.endswith(".pptx"):
            return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        return "application/zip"
    if lower.endswith((".txt", ".log", ".env", ".csv", ".json", ".yaml", ".yml", ".md", ".xml")):
        return "text/plain"
    return "application/octet-stream"


def _extract_ooxml_meta(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    extracted_text: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in ("docProps/core.xml", "docProps/app.xml"):
                if member in zf.namelist():
                    root = ET.fromstring(zf.read(member))
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        if elem.text and elem.text.strip():
                            meta[tag] = elem.text.strip()[:300]
            # Sample XML text for accidental secrets/PII inside Office docs
            for name in zf.namelist():
                if name.endswith(".xml") and any(
                    name.startswith(p) for p in ("word/", "xl/sharedStrings", "ppt/slides/")
                ):
                    raw_xml = zf.read(name)[:200_000].decode("utf-8", errors="ignore")
                    extracted_text.append(re.sub(r"<[^>]+>", " ", raw_xml))
    except Exception as exc:
        meta["parse_warning"] = str(exc)
    return {"metadata": meta, "text": "\n".join(extracted_text)}


def _extract_pdf_meta(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    text_sample = data[:400_000].decode("latin-1", errors="ignore")
    for field in ("Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate"):
        m = re.search(rf"/{field}\s*\(([^)]{{1,200}})\)", text_sample)
        if m:
            meta[field] = m.group(1).strip()
    xmp_creator = re.search(r"<dc:creator[^>]*>.*?<rdf:li[^>]*>([^<]+)</rdf:li>", text_sample, re.S)
    if xmp_creator:
        meta["xmp_creator"] = xmp_creator.group(1).strip()
    return {"metadata": meta, "text": text_sample}


def _extract_png_meta(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    pos = 8
    while pos + 8 <= len(data):
        length, chunk_type = struct.unpack(">I4s", data[pos:pos + 8])
        chunk_data = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if chunk_type == b"tEXt" and b"\x00" in chunk_data:
            k, _, v = chunk_data.partition(b"\x00")
            meta[k.decode("latin-1", errors="ignore")] = v.decode("latin-1", errors="ignore")[:300]
        elif chunk_type == b"zTXt" and b"\x00" in chunk_data:
            k, _, rest = chunk_data.partition(b"\x00")
            if len(rest) > 1:
                try:
                    val = zlib.decompress(rest[1:]).decode("utf-8", errors="ignore")
                    meta[k.decode("latin-1", errors="ignore")] = val[:300]
                except Exception:
                    pass
        elif chunk_type == b"iTXt" and b"\x00" in chunk_data:
            k, _, rest = chunk_data.partition(b"\x00")
            meta[k.decode("latin-1", errors="ignore")] = rest.decode("utf-8", errors="ignore")[:300]
        elif chunk_type == b"IEND":
            break
    return {"metadata": meta, "text": " ".join(str(v) for v in meta.values())}


def _extract_jpeg_exif(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    pos = 2
    exif_tags = {
        0x010F: "CameraMake",
        0x0110: "CameraModel",
        0x0131: "Software",
        0x0132: "DateTime",
        0x013B: "Artist",
        0x8825: "GPSInfoIFDPointer",
    }
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xD9 or marker == 0xDA:
            break
        seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        seg = data[pos + 4:pos + 2 + seg_len]
        pos += 2 + seg_len
        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            tiff = seg[6:]
            if len(tiff) < 8:
                continue
            endian = "<" if tiff[:2] == b"II" else ">" if tiff[:2] == b"MM" else None
            if not endian:
                continue
            ifd_off = struct.unpack(endian + "I", tiff[4:8])[0]
            if ifd_off + 2 > len(tiff):
                continue
            count = struct.unpack(endian + "H", tiff[ifd_off:ifd_off + 2])[0]
            for i in range(min(count, 64)):
                ent_off = ifd_off + 2 + i * 12
                if ent_off + 12 > len(tiff):
                    break
                tag, typ, cnt, val_off = struct.unpack(endian + "HHII", tiff[ent_off:ent_off + 12])
                if tag == 0x8825:
                    meta["GPS_EXIF_Present"] = True
                elif tag in exif_tags and typ == 2 and cnt > 0:
                    if cnt <= 4:
                        raw_str = tiff[ent_off + 8:ent_off + 8 + cnt]
                    else:
                        raw_str = tiff[val_off:val_off + min(cnt, 200)]
                    val = raw_str.rstrip(b"\x00").decode("utf-8", errors="ignore").strip()
                    if val:
                        meta[exif_tags[tag]] = val
    return {"metadata": meta, "text": " ".join(str(v) for v in meta.values())}


def analyze_file_metadata(filename: str, data: bytes, *, redact: bool = True) -> Dict[str, Any]:
    """
    Pure-Python forensic file analyzer: computes MD5/SHA1/SHA256, extracts EXIF/PDF/OOXML/PNG metadata,
    flags GPS / author / internal software leaks, and scans embedded text for PII & secrets.
    """
    if len(data) > 10 * 1024 * 1024:
        raise ValueError("File exceeds 10 MB maximum analysis limit.")

    mime = _detect_mime(filename, data)
    hashes = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

    extracted: Dict[str, Any] = {"metadata": {}, "text": ""}
    if "openxmlformats" in mime:
        extracted = _extract_ooxml_meta(data)
    elif mime == "application/pdf":
        extracted = _extract_pdf_meta(data)
    elif mime == "image/png":
        extracted = _extract_png_meta(data)
    elif mime == "image/jpeg":
        extracted = _extract_jpeg_exif(data)
    elif mime.startswith("text/") or len(data) <= 512_000:
        extracted = {"metadata": {}, "text": data.decode("utf-8", errors="ignore")}

    meta = extracted["metadata"]
    exposure = scan_text_for_exposure(extracted["text"], redact=redact)
    findings = list(exposure["findings"])

    if meta.get("GPS_EXIF_Present"):
        findings.append(
            {
                "collector": "file_metadata_forensics",
                "category": "metadata_leak",
                "severity": "high",
                "title": f"Embedded GPS Coordinates Detected in EXIF of {filename}",
                "entity_type": "file",
                "normalized_value": filename,
                "confidence": "verified",
                "evidence": {"sha256": hashes["sha256"], "metadata": meta},
            }
        )

    identity_fields = {
        k: meta[k]
        for k in ("creator", "lastModifiedBy", "Author", "Artist", "Company", "xmp_creator")
        if k in meta
    }
    if identity_fields:
        findings.append(
            {
                "collector": "file_metadata_forensics",
                "category": "metadata_leak",
                "severity": "medium",
                "title": f"Author / Identity Metadata Leaked in {filename}",
                "entity_type": "file",
                "normalized_value": filename,
                "confidence": "verified",
                "evidence": {"identity_fields": identity_fields, "sha256": hashes["sha256"]},
            }
        )

    return {
        "filename": filename,
        "size_bytes": len(data),
        "mime_type": mime,
        "hashes": hashes,
        "metadata": meta,
        "exposure": {
            "total_matches": exposure["total_matches"],
            "risk_score": exposure["risk_score"],
            "leak_indicators": exposure["leak_indicators"],
            "pii_indicators": exposure["pii_indicators"],
        },
        "findings": findings,
    }
