"""
Pure VirusTotal response interpretation - no network calls, fully unit
testable, following the same pattern as scan_analysis.py in Module 3.

VirusTotal's API returns, for any IP/domain/URL/hash it has data on:
    data.attributes.last_analysis_stats = {
        "malicious": int, "suspicious": int, "harmless": int,
        "undetected": int, "timeout": int
    }
That's the count of security vendors (out of ~70+) that flagged the
target each way. We turn that into our own three-tier verdict.
"""

import base64
from dataclasses import dataclass

from app.models.threat_intel import Verdict


@dataclass
class LookupResult:
    verdict: Verdict
    malicious_count: int
    suspicious_count: int
    total_engines: int
    summary: str


def url_to_vt_id(url: str) -> str:
    """
    VirusTotal identifies URLs by the base64url encoding of the URL
    itself, with trailing '=' padding stripped. This is documented VT API
    behavior, not something we invented - see VT API v3 docs for /urls/{id}.
    """
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def interpret_analysis_stats(stats: dict) -> LookupResult:
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    timeout = stats.get("timeout", 0)
    total = malicious + suspicious + harmless + undetected + timeout

    if malicious > 0:
        verdict = Verdict.MALICIOUS
        summary = f"{malicious} of {total} security vendors flagged this as malicious."
    elif suspicious > 0:
        verdict = Verdict.SUSPICIOUS
        summary = f"{suspicious} of {total} security vendors flagged this as suspicious."
    else:
        verdict = Verdict.CLEAN
        summary = f"No vendors flagged this as malicious, out of {total} that analyzed it."

    return LookupResult(
        verdict=verdict,
        malicious_count=malicious,
        suspicious_count=suspicious,
        total_engines=total,
        summary=summary,
    )


def unknown_result() -> LookupResult:
    """Used when VirusTotal has no record at all for this target (404) -
    genuinely different from 'clean', since it means no vendor has ever
    analyzed it, not that they analyzed it and found nothing."""
    return LookupResult(
        verdict=Verdict.UNKNOWN,
        malicious_count=0,
        suspicious_count=0,
        total_engines=0,
        summary="Not previously analyzed by VirusTotal - no data available.",
    )


# ---------------------------------------------------------------------------
# IOC input validation (CG-10). The value is placed in a provider URL path,
# so it must be strictly validated per type before any request is made.
# ---------------------------------------------------------------------------
import ipaddress as _ipaddress
import re as _re
from urllib.parse import urlparse as _urlparse

_DOMAIN_RE = _re.compile(r"^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{0,62}(?<!-)$")
_HASH_RE = _re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


class InvalidIndicatorError(ValueError):
    pass


def normalize_indicator(lookup_type: str, value: str) -> str:
    """Validate and canonicalise an IOC. Raises InvalidIndicatorError."""
    raw = (value or "").strip()
    if not raw or len(raw) > 2048:
        raise InvalidIndicatorError("Indicator is empty or too long.")
    if lookup_type == "ip":
        try:
            return str(_ipaddress.ip_address(raw))
        except ValueError as exc:
            raise InvalidIndicatorError("Not a valid IPv4 or IPv6 address.") from exc
    if lookup_type == "domain":
        domain = raw.lower().rstrip(".")
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidIndicatorError("Not a valid domain name.") from exc
        if not _DOMAIN_RE.match(domain):
            raise InvalidIndicatorError("Not a valid domain name (e.g. example.com).")
        return domain
    if lookup_type == "url":
        parsed = _urlparse(raw)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or any(c.isspace() for c in raw):
            raise InvalidIndicatorError("URL must be an absolute http:// or https:// URL.")
        return raw
    if lookup_type == "hash":
        h = raw.lower()
        if not _HASH_RE.match(h):
            raise InvalidIndicatorError("Hash must be an MD5 (32), SHA-1 (40) or SHA-256 (64) hex digest.")
        return h
    raise InvalidIndicatorError("Unsupported indicator type.")
