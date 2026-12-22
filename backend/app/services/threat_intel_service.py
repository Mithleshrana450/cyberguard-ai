"""
Threat intelligence orchestration (Phase 4.4: multi-provider).

A lookup asks every configured provider that supports the indicator type
(in parallel), combines their answers into one score / verdict / confidence,
stores the lookup (history) and updates the organization's IOC store.

Caching: each provider's answer is cached in Redis for 1 hour per indicator
(free tiers have tight quotas; reputation does not change by the second).
Errors and rate-limit answers are never cached.

Combining (documented in docs/API_DOCUMENTATION.md):
  score      = highest provider score, +10 for each additional provider that
               also scores >= 50 (agreement), capped at 100
  verdict    = malicious >= 70, suspicious >= 40, clean if any provider
               returned data and none flagged it, otherwise unknown
  confidence = high (>= 2 providers flag it), medium (1 flags it, or >= 2
               returned data), low otherwise
If no provider is configured for the type -> 503; if every configured
provider failed -> 502 (or 429 when all were rate limited). Nothing is
stored in those cases, so no result is ever invented.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.threat_intel import LookupType, ThreatLookup, Verdict
from app.services import threat_intel_analysis as tia
from app.services import ti_providers
from app.services.ti_providers import ProviderResult

CACHE_TTL_SECONDS = 3600
CACHEABLE = {"ok", "not_found"}


def combine(results: list[ProviderResult]) -> dict:
    answered = [r for r in results if r.status in ("ok", "not_found")]
    with_data = [r for r in results if r.status == "ok"]
    flagged = [r for r in with_data if r.score >= 50]
    score = max((r.score for r in with_data), default=0)
    if len(flagged) >= 2:
        score = min(100, score + 10 * (len(flagged) - 1))
    if score >= ti_providers.MALICIOUS_AT:
        verdict = Verdict.MALICIOUS
    elif score >= ti_providers.SUSPICIOUS_AT:
        verdict = Verdict.SUSPICIOUS
    elif any(r.verdict == "clean" for r in with_data):
        verdict = Verdict.CLEAN
    else:
        verdict = Verdict.UNKNOWN
    if len(flagged) >= 2:
        confidence = "high"
    elif len(flagged) == 1 or len(with_data) >= 2:
        confidence = "medium"
    else:
        confidence = "low"
    parts = [f"{ti_providers.PROVIDERS[r.provider]['name']}: {r.summary}" for r in answered]
    if not parts:
        summary = "No provider returned data."
    else:
        summary = " ".join(parts)
    return {"score": score, "verdict": verdict, "confidence": confidence, "summary": summary[:4000]}


def _query_all(redis_client, ioc_type: str, value: str) -> list[ProviderResult]:
    pids = ti_providers.applicable(ioc_type, value)
    results: dict[str, ProviderResult] = {}
    to_fetch = []
    for pid in pids:
        cached = redis_client.get(f"ti:{pid}:{ioc_type}:{value}")
        if cached:
            results[pid] = ProviderResult(**json.loads(cached))
        elif ti_providers.is_configured(pid):
            to_fetch.append(pid)
        else:
            results[pid] = ti_providers.query(pid, ioc_type, value)  # not_configured, no network
    if to_fetch:
        with ThreadPoolExecutor(max_workers=len(to_fetch)) as pool:
            for pid, res in zip(to_fetch, pool.map(lambda p: ti_providers.query(p, ioc_type, value), to_fetch)):
                results[pid] = res
                if res.status in CACHEABLE:
                    redis_client.setex(f"ti:{pid}:{ioc_type}:{value}", CACHE_TTL_SECONDS, json.dumps(res.to_dict()))
    return [results[p] for p in pids]


def run_lookup(db: Session, redis_client, user_id, lookup_type: LookupType, value: str,
               organization_id=None, *, update_store: bool = True) -> ThreatLookup:
    from app.services.ioc_service import refang

    try:
        value = tia.normalize_indicator(lookup_type.value, refang(value or ""))
    except tia.InvalidIndicatorError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))

    results = _query_all(redis_client, lookup_type.value, value)
    configured = [r for r in results if r.status != "not_configured"]
    if not configured:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Threat intelligence is not configured for this indicator type. An administrator needs to set at least "
            "one provider key (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY or URLHAUS_AUTH_KEY).",
        )
    if not any(r.status in ("ok", "not_found") for r in configured):
        if all(r.status == "rate_limited" for r in configured):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                                "Every configured provider is rate limited. Try again shortly.")
        detail = "; ".join(f"{ti_providers.PROVIDERS[r.provider]['name']}: {r.summary}" for r in configured)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"No provider could be reached. {detail}"[:500])

    combined = combine(results)
    vt = next((r for r in results if r.provider == "virustotal" and r.status == "ok"), None)
    lookup = ThreatLookup(
        user_id=user_id,
        organization_id=organization_id,
        lookup_type=lookup_type,
        query_value=value,
        verdict=combined["verdict"],
        malicious_count=(vt.details.get("malicious", 0) if vt else 0),
        suspicious_count=(vt.details.get("suspicious", 0) if vt else 0),
        total_engines=(vt.details.get("engines", 0) if vt else 0),
        summary=combined["summary"],
        score=combined["score"],
        confidence=combined["confidence"],
        providers=json.dumps([r.to_dict() for r in results]),
    )
    db.add(lookup)
    db.flush()
    if update_store and organization_id is not None:
        from app.services import ioc_service

        ioc_service.upsert_from_lookup(db, organization_id, user_id, lookup)
    db.commit()
    db.refresh(lookup)
    return lookup
