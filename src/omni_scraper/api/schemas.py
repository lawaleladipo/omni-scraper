"""Strict Pydantic v2 request and response schemas for Omni-Scraper API v1."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    org_name: Optional[str] = Field(default=None, max_length=140)
    cf_turnstile_response: Optional[str] = Field(default=None, alias="cf-turnstile-response", max_length=2048)

    model_config = {"populate_by_name": True}


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    cf_turnstile_response: Optional[str] = Field(default=None, alias="cf-turnstile-response", max_length=2048)

    model_config = {"populate_by_name": True}


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    role: Literal["org_analyst", "org_admin", "individual"] = "org_analyst"


class DomainChallengeRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)


class ScanCreateRequest(BaseModel):
    scan_type: Literal[
        "individual",
        "organization",
        "brand",
        "staff_audit",
        "infrastructure",
        "threat_intel",
        "pii_scan",
        "darkweb_crawl",
    ]
    target: str = Field(min_length=1, max_length=5000)
    scope_attestation: str = Field(
        default="Authorized defensive self-check / organization exposure assessment",
        min_length=8,
        max_length=400,
    )
    options: Dict[str, Any] = Field(default_factory=dict)
    cf_turnstile_response: Optional[str] = Field(default=None, alias="cf-turnstile-response", max_length=2048)

    model_config = {"populate_by_name": True}


class PasswordCheckRequest(BaseModel):
    password: Optional[str] = Field(default=None, max_length=256)
    sha1_hash: Optional[str] = Field(default=None, min_length=40, max_length=40)
    sha1_prefix: Optional[str] = Field(default=None, min_length=5, max_length=5)


class PIIScanRequest(BaseModel):
    content: str = Field(min_length=1, max_length=200000)
    redact: bool = True


class PhoneIntelRequest(BaseModel):
    phone_number: str = Field(min_length=5, max_length=32)
    default_region: str = Field(default="NG", min_length=2, max_length=2)


class ThreatFeedRequest(BaseModel):
    indicator: str = Field(min_length=2, max_length=255)
    kind: Optional[Literal["ip", "domain", "email", "sha256", "username"]] = None
    redact: bool = True
    cf_turnstile_response: Optional[str] = Field(default=None, alias="cf-turnstile-response", max_length=2048)

    model_config = {"populate_by_name": True}


class CisaKevRequest(BaseModel):
    cves: List[str] = Field(min_length=1, max_length=100)


class WebhookTestRequest(BaseModel):
    webhook_url: Optional[str] = Field(default=None, max_length=500)


class RagSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=500)
    categories: Optional[List[str]] = None
    top_k: int = Field(default=4, ge=1, le=10)


class WatchlistCreateRequest(BaseModel):
    asset_type: Literal["domain", "email", "brand", "ip", "username"]
    value: str = Field(min_length=2, max_length=255)
    label: str = Field(min_length=2, max_length=120)
    interval_hours: int = Field(default=24, ge=1, le=720)


class FeedbackRequest(BaseModel):
    job_id: str = Field(min_length=4, max_length=64)
    rating: Literal["up", "down"]
    correction: Optional[str] = Field(default=None, max_length=1000)
