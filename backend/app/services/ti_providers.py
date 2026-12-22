"""
Threat-intelligence provider adapters (Phase 4.4).

Each provider turns one indicator into a ProviderResult. Interpretation is a
pure function of the provider's JSON (unit-testable); network access goes
through `_http_get` / `_http_post` so tests can replace them.

Status values:
  ok              provider answered with data about the indicator
  not_found       provider has no record (NOT the same as clean)
  not_configured  no API key set - skipped, never guessed
  rate_limited    provider quota reached
  error           network/HTTP/parse failure
Providers that do not support a type (e.g. AbuseIPDB for domains) are simply
not asked.

Scores are 0-100 and mean "how strongly this provider says malicious":
>= 70 malicious, >= 40 suspicious. The mapping per provider is documented
in each interpreter and in docs/API_DOCUMENTATION.md.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from urllib.parse import quote

import requests

from app.core.config import settings
from app.services import threat_intel_analysis as tia

TIMEOUT = 10
MALICIOUS_AT = 70
SUSPICIOUS_AT = 40


@dataclass
class ProviderResult:
    provider: str
    status: str
    verdict: str = "unknown"  # malicious | suspicious | clean | unknown
    score: int = 0
    summary: str = ""
    reference: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def verdict_for(score: int, has_data: bool) -> str:
    if score >= MALICIOUS_AT:
        return "malicious"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "clean" if has_data else "unknown"


def _http_get(url, **kw):
    return requests.get(url, timeout=TIMEOUT, **kw)


def _http_post(url, **kw):
    return requests.post(url, timeout=TIMEOUT, **kw)


def _failure(name: str, response) -> ProviderResult | None:
    code = response.status_code
    if code == 404:
        return ProviderResult(name, "not_found", summary="No record for this indicator.")
    if code == 429:
        return ProviderResult(name, "rate_limited", summary="Provider rate limit reached; try again later.")
    if code in (401, 403):
        return ProviderResult(name, "error", summary="Provider rejected the configured API key.")
    if code >= 400:
        return ProviderResult(name, "error", summary=f"Provider returned HTTP {code}.")
    return None


# --------------------------------------------------------------------------
# VirusTotal (ip, domain, url, hash)
# --------------------------------------------------------------------------

def interpret_virustotal(stats: dict) -> ProviderResult:
    """Engine counts -> score: >=5 malicious 95, 3-4 85, 1-2 70; suspicious-only 40; none flagged 0 (clean)."""
    r = tia.interpret_analysis_stats(stats)
    m, s = r.malicious_count, r.suspicious_count
    score = 95 if m >= 5 else 85 if m >= 3 else 70 if m >= 1 else 40 if s >= 1 else 0
    return ProviderResult("virustotal", "ok", verdict_for(score, True), score, r.summary,
                          details={"malicious": m, "suspicious": s, "engines": r.total_engines})


def query_virustotal(ioc_type: str, value: str) -> ProviderResult:
    base = "https://www.virustotal.com/api/v3"
    path = {
        "ip": f"ip_addresses/{quote(value, safe='')}", "domain": f"domains/{quote(value, safe='')}",
        "url": f"urls/{tia.url_to_vt_id(value)}", "hash": f"files/{quote(value, safe='')}",
    }[ioc_type]
    gui = {"ip": "ip-address", "domain": "domain", "url": "url", "hash": "file"}[ioc_type]
    ref = f"https://www.virustotal.com/gui/{gui}/{tia.url_to_vt_id(value) if ioc_type == 'url' else quote(value, safe='')}"
    resp = _http_get(f"{base}/{path}", headers={"x-apikey": settings.VIRUSTOTAL_API_KEY})
    fail = _failure("virustotal", resp)
    if fail:
        fail.reference = ref if fail.status == "not_found" else ""
        if fail.status == "not_found":
            fail.summary = "Not previously analyzed by VirusTotal."
        return fail
    result = interpret_virustotal(resp.json()["data"]["attributes"]["last_analysis_stats"])
    result.reference = ref
    return result


# --------------------------------------------------------------------------
# AbuseIPDB (ip)
# --------------------------------------------------------------------------

def interpret_abuseipdb(data: dict) -> ProviderResult:
    """abuseConfidenceScore is used as the score; allowlisted (isWhitelisted) addresses score 0."""
    reports = int(data.get("totalReports") or 0)
    confidence = int(data.get("abuseConfidenceScore") or 0)
    whitelisted = bool(data.get("isWhitelisted"))
    score = 0 if whitelisted else max(0, min(100, confidence))
    where = ", ".join(x for x in (data.get("isp"), data.get("countryCode"), data.get("usageType")) if x)
    summary = (f"Abuse confidence {confidence}% from {reports} report(s)" + (f" ({where})" if where else "")
               + ("; allowlisted by AbuseIPDB." if whitelisted else "."))
    return ProviderResult("abuseipdb", "ok", verdict_for(score, True), score, summary,
                          details={"reports": reports, "abuse_confidence": confidence, "whitelisted": whitelisted,
                                   "country": data.get("countryCode"), "isp": data.get("isp")})


def query_abuseipdb(ioc_type: str, value: str) -> ProviderResult:
    resp = _http_get("https://api.abuseipdb.com/api/v2/check",
                     params={"ipAddress": value, "maxAgeInDays": 90},
                     headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"})
    fail = _failure("abuseipdb", resp)
    if fail:
        return fail
    result = interpret_abuseipdb(resp.json().get("data") or {})
    result.reference = f"https://www.abuseipdb.com/check/{quote(value, safe='')}"
    return result


# --------------------------------------------------------------------------
# AlienVault OTX (ip, domain, url, hash)
# --------------------------------------------------------------------------

def interpret_otx(data: dict) -> ProviderResult:
    """Community pulses: >=5 -> 75 (malicious), 1-4 -> 45 (suspicious), 0 -> no verdict.
    Indicators OTX marks as allowlisted ("whitelist" validation) score 0 and read as clean."""
    count = int((data.get("pulse_info") or {}).get("count") or 0)
    allowlisted = any("whitelist" in str(v.get("source", "")).lower() or "whitelist" in str(v.get("name", "")).lower()
                      for v in (data.get("validation") or []) if isinstance(v, dict))
    if allowlisted:
        return ProviderResult("otx", "ok", "clean", 0, "Allowlisted by AlienVault OTX.", details={"pulses": count})
    score = 75 if count >= 5 else 45 if count >= 1 else 0
    summary = f"Referenced in {count} OTX community pulse(s)." if count else "Not referenced in any OTX pulse."
    # Zero pulses is absence of evidence, not a clean bill: verdict stays unknown.
    return ProviderResult("otx", "ok", verdict_for(score, count > 0), score, summary, details={"pulses": count})


def query_otx(ioc_type: str, value: str) -> ProviderResult:
    if ioc_type == "ip":
        section = "IPv6" if ipaddress.ip_address(value).version == 6 else "IPv4"
    else:
        section = {"domain": "domain", "url": "url", "hash": "file"}[ioc_type]
    resp = _http_get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general",
                     headers={"X-OTX-API-KEY": settings.OTX_API_KEY})
    fail = _failure("otx", resp)
    if fail:
        return fail
    result = interpret_otx(resp.json())
    ref_section = {"ip": "ip", "domain": "domain", "url": "url", "hash": "file"}[ioc_type]
    result.reference = f"https://otx.alienvault.com/indicator/{ref_section}/{quote(value, safe='')}"
    return result


# --------------------------------------------------------------------------
# URLhaus by abuse.ch (url, domain, ip, md5/sha256 hash)
# --------------------------------------------------------------------------

def interpret_urlhaus(kind: str, data: dict) -> ProviderResult:
    """url: online 95, offline/unknown 60.  host: any online URL 90, otherwise known 60.
    payload: known malware sample 90.  no_results -> not_found."""
    status = data.get("query_status")
    if status == "no_results":
        return ProviderResult("urlhaus", "not_found", summary="Not listed in URLhaus.")
    if status != "ok":
        return ProviderResult("urlhaus", "error", summary=f"URLhaus query status: {str(status)[:60]}.")
    if kind == "url":
        online = data.get("url_status") == "online"
        score = 95 if online else 60
        tags = ", ".join(data.get("tags") or [])
        summary = f"Listed as {data.get('threat') or 'malicious'} URL ({data.get('url_status') or 'unknown'})" + (f"; tags: {tags}" if tags else "") + "."
        return ProviderResult("urlhaus", "ok", verdict_for(score, True), score, summary,
                              reference=data.get("urlhaus_reference", ""),
                              details={"url_status": data.get("url_status"), "threat": data.get("threat")})
    if kind == "host":
        urls = data.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        score = 90 if online else 60
        return ProviderResult("urlhaus", "ok", verdict_for(score, True), score,
                              f"Hosts {data.get('url_count', len(urls))} known malware URL(s), {online} online.",
                              reference=data.get("urlhaus_reference", ""), details={"urls": data.get("url_count"), "online": online})
    sig = data.get("signature") or "unknown family"
    return ProviderResult("urlhaus", "ok", "malicious", 90,
                          f"Known malware payload ({data.get('file_type') or 'file'}, {sig}).",
                          details={"signature": data.get("signature"), "file_type": data.get("file_type")})


def query_urlhaus(ioc_type: str, value: str) -> ProviderResult:
    base = "https://urlhaus-api.abuse.ch/v1"
    headers = {"Auth-Key": settings.URLHAUS_AUTH_KEY}
    if ioc_type == "url":
        kind, resp = "url", _http_post(f"{base}/url/", data={"url": value}, headers=headers)
    elif ioc_type in ("ip", "domain"):
        kind, resp = "host", _http_post(f"{base}/host/", data={"host": value}, headers=headers)
    else:
        field_name = "md5_hash" if len(value) == 32 else "sha256_hash"
        kind, resp = "payload", _http_post(f"{base}/payload/", data={field_name: value}, headers=headers)
    fail = _failure("urlhaus", resp)
    if fail:
        return fail
    result = interpret_urlhaus(kind, resp.json())
    if kind == "payload" and result.status == "ok":
        result.reference = f"https://urlhaus.abuse.ch/browse.php?search={quote(value, safe='')}"
    return result


# --------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------

def _supports_urlhaus(ioc_type: str, value: str) -> bool:
    return ioc_type != "hash" or len(value) in (32, 64)  # URLhaus has no SHA-1 lookup


PROVIDERS = {
    "virustotal": {"name": "VirusTotal", "key": "VIRUSTOTAL_API_KEY", "types": {"ip", "domain", "url", "hash"},
                   "query": query_virustotal, "signup": "https://www.virustotal.com/gui/join-us"},
    "abuseipdb": {"name": "AbuseIPDB", "key": "ABUSEIPDB_API_KEY", "types": {"ip"},
                  "query": query_abuseipdb, "signup": "https://www.abuseipdb.com/register"},
    "otx": {"name": "AlienVault OTX", "key": "OTX_API_KEY", "types": {"ip", "domain", "url", "hash"},
            "query": query_otx, "signup": "https://otx.alienvault.com/"},
    "urlhaus": {"name": "URLhaus (abuse.ch)", "key": "URLHAUS_AUTH_KEY", "types": {"ip", "domain", "url", "hash"},
                "query": query_urlhaus, "signup": "https://auth.abuse.ch/"},
}


def is_configured(provider_id: str) -> bool:
    return bool((getattr(settings, PROVIDERS[provider_id]["key"], "") or "").strip())


def applicable(ioc_type: str, value: str) -> list[str]:
    out = []
    for pid, meta in PROVIDERS.items():
        if ioc_type not in meta["types"]:
            continue
        if pid == "urlhaus" and not _supports_urlhaus(ioc_type, value):
            continue
        out.append(pid)
    return out


def query(provider_id: str, ioc_type: str, value: str) -> ProviderResult:
    if not is_configured(provider_id):
        return ProviderResult(provider_id, "not_configured",
                              summary=f"{PROVIDERS[provider_id]['name']} is not configured "
                                      f"({PROVIDERS[provider_id]['key']} is not set).")
    try:
        return PROVIDERS[provider_id]["query"](ioc_type, value)
    except (requests.RequestException, OSError, ValueError, KeyError, TypeError) as exc:
        return ProviderResult(provider_id, "error", summary=f"Lookup failed: {type(exc).__name__}.")


def status() -> list[dict]:
    return [{"id": pid, "name": m["name"], "configured": is_configured(pid), "types": sorted(m["types"]),
             "env_var": m["key"], "signup_url": m["signup"]} for pid, m in PROVIDERS.items()]
