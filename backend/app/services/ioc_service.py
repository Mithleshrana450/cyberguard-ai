"""
Indicator (IOC) store (Phase 4.4): one row per organization + type + value.

Sources: `lookup` (created/updated by multi-provider lookups), `manual`
(added by an analyst) and `import` (bulk paste). Analyst verdicts
(manual/import) are not overwritten by later lookups; lookups still refresh
score, confidence and provider data.

SIEM use (siem_pipeline ioc rule): an indicator matches events when it is
not expired AND (verdict is malicious OR it is on the watchlist) AND its
verdict is not clean. Clean = allowlisted, never alerts. Domain indicators
also match subdomains (evil.example matches a.b.evil.example).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.threat_intel import Ioc, LookupType, ThreatLookup, Verdict
from app.services import threat_intel_analysis as tia
from app.services.audit_log import record_audit_log

ANALYST_SOURCES = {"manual", "import"}
MAX_IMPORT = 1000
MAX_TAGS_LEN = 500
DEFAULT_TTL_DAYS = {LookupType.IP: 30, LookupType.DOMAIN: 90, LookupType.URL: 90, LookupType.HASH: None}
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.I)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt):
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


def value_key(ioc_type: LookupType | str, value: str) -> str:
    t = ioc_type.value if isinstance(ioc_type, LookupType) else ioc_type
    return hashlib.sha256(f"{t}:{value}".encode()).hexdigest()


def default_expiry(ioc_type: LookupType, now: datetime | None = None) -> datetime | None:
    days = DEFAULT_TTL_DAYS[ioc_type]
    return None if days is None else (now or _now()) + timedelta(days=days)


def clean_tags(tags) -> str:
    if isinstance(tags, str):
        tags = tags.split(",")
    seen = []
    for t in tags or []:
        t = re.sub(r"[^\w.:/-]+", "-", str(t).strip().lower()).strip("-")[:40]
        if t and t not in seen:
            seen.append(t)
    return ",".join(seen)[:MAX_TAGS_LEN]


def refang(raw: str) -> str:
    """Undo common defanging used in threat reports: hxxp://, [.], (.), [:], [at]."""
    s = raw.strip().strip("\"'<>")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    s = re.sub(r"^fxp", "ftp", s, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"),
                 ("[://]", "://"), ("[at]", "@")):
        s = s.replace(a, b).replace(a.upper(), b)
    return s


def detect(raw: str, forced: str | None = None) -> tuple[LookupType, str]:
    """Detect and normalize an indicator. Raises tia.InvalidIndicatorError."""
    s = refang(raw)
    if forced and forced != "auto":
        t = LookupType(forced)
    else:
        try:
            ipaddress.ip_address(s)
            t = LookupType.IP
        except ValueError:
            if _HASH_RE.match(s):
                t = LookupType.HASH
            elif re.match(r"^https?://", s, re.I):
                t = LookupType.URL
            else:
                t = LookupType.DOMAIN
    return t, tia.normalize_indicator(t.value, s)


def _get(db: Session, org_id, ioc_type: LookupType, value: str) -> Ioc | None:
    return db.query(Ioc).filter(Ioc.organization_id == org_id, Ioc.value_key == value_key(ioc_type, value)).first()


def _assert_capacity(db: Session, org_id, adding: int = 1) -> None:
    from app.services import plan_service

    plan_service.assert_within(db, org_id, "max_iocs", count(db, org_id), adding)


def count(db: Session, org_id) -> int:
    return db.query(func.count(Ioc.id)).filter(Ioc.organization_id == org_id).scalar()


# --------------------------------------------------------------------------
# from lookups
# --------------------------------------------------------------------------

def upsert_from_lookup(db: Session, org_id, user_id, lookup: ThreatLookup) -> Ioc | None:
    """Track malicious/suspicious lookups; refresh any indicator already tracked."""
    now = _now()
    ioc = _get(db, org_id, lookup.lookup_type, lookup.query_value)
    flagged = lookup.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
    if ioc is None:
        if not flagged:
            return None
        from app.services import plan_service

        plan = plan_service.plan_for(db, org_id)
        if plan.max_iocs is not None and count(db, org_id) >= plan.max_iocs:
            return None  # the lookup itself still succeeds; the store is full
        ioc = Ioc(organization_id=org_id, ioc_type=lookup.lookup_type, value=lookup.query_value,
                  value_key=value_key(lookup.lookup_type, lookup.query_value), verdict=lookup.verdict,
                  source="lookup", created_by=user_id, expires_at=default_expiry(lookup.lookup_type, now))
        db.add(ioc)
    elif ioc.source not in ANALYST_SOURCES:
        ioc.verdict = lookup.verdict
        if flagged:
            ioc.expires_at = default_expiry(ioc.ioc_type, now)
    ioc.score = lookup.score
    ioc.confidence = lookup.confidence
    ioc.last_checked_at = now
    ioc.last_lookup_id = lookup.id
    return ioc


# --------------------------------------------------------------------------
# analyst operations
# --------------------------------------------------------------------------

def _expiry_from(payload_days, ioc_type: LookupType):
    if payload_days is None:
        return default_expiry(ioc_type)
    if payload_days == 0:
        return None
    return _now() + timedelta(days=payload_days)


def create(db: Session, ctx: TenantContext, raw_value: str, ioc_type: str | None, verdict: Verdict,
           tags="", description: str = "", on_watchlist: bool = False, expires_in_days: int | None = None) -> Ioc:
    try:
        t, value = detect(raw_value, ioc_type)
    except tia.InvalidIndicatorError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    if _get(db, ctx.org_id, t, value):
        raise HTTPException(status.HTTP_409_CONFLICT, "This indicator is already in your list.")
    _assert_capacity(db, ctx.org_id)
    ioc = Ioc(organization_id=ctx.org_id, ioc_type=t, value=value, value_key=value_key(t, value), verdict=verdict,
              source="manual", tags=clean_tags(tags), description=(description or "")[:4000],
              on_watchlist=on_watchlist, expires_at=_expiry_from(expires_in_days, t), created_by=ctx.user_id)
    db.add(ioc)
    record_audit_log(db, ctx.user_id, "intel.ioc_created", details=f"{t.value} {value[:200]} {verdict.value}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(ioc)
    return ioc


def mark_malicious(db: Session, ctx: TenantContext, value: str, description: str) -> Ioc:
    """Add the indicator, or make an existing one malicious and unexpired."""
    t, value = detect(value)
    ioc = _get(db, ctx.org_id, t, value)
    if ioc is None:
        return create(db, ctx, value, t.value, Verdict.MALICIOUS, description=description)
    if ioc.expires_at is not None:
        ioc.expires_at = default_expiry(t)
    return update(db, ctx, ioc.id, {"verdict": Verdict.MALICIOUS})


def update(db: Session, ctx: TenantContext, ioc_id, changes: dict) -> Ioc:
    ioc = get_owned_or_404(db, Ioc, ioc_id, ctx, "Indicator")
    notes = []
    if changes.get("verdict") is not None and changes["verdict"] != ioc.verdict:
        notes.append(f"verdict {ioc.verdict.value}->{changes['verdict'].value}")
        ioc.verdict = changes["verdict"]
        ioc.source = "manual" if ioc.source == "lookup" else ioc.source  # analyst decision now wins
    if changes.get("tags") is not None:
        ioc.tags = clean_tags(changes["tags"])
    if changes.get("description") is not None:
        ioc.description = changes["description"][:4000]
    if changes.get("on_watchlist") is not None and changes["on_watchlist"] != ioc.on_watchlist:
        ioc.on_watchlist = changes["on_watchlist"]
        notes.append(f"watchlist={ioc.on_watchlist}")
    if "expires_in_days" in changes and changes["expires_in_days"] is not None:
        ioc.expires_at = None if changes["expires_in_days"] == 0 else _now() + timedelta(days=changes["expires_in_days"])
        notes.append(f"expires={ioc.expires_at.date() if ioc.expires_at else 'never'}")
    record_audit_log(db, ctx.user_id, "intel.ioc_updated",
                     details=f"{ioc.ioc_type.value} {ioc.value[:200]} {' '.join(notes)}"[:500],
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(ioc)
    return ioc


def delete(db: Session, ctx: TenantContext, ioc_id) -> None:
    ioc = get_owned_or_404(db, Ioc, ioc_id, ctx, "Indicator")
    record_audit_log(db, ctx.user_id, "intel.ioc_deleted", details=f"{ioc.ioc_type.value} {ioc.value[:200]}",
                     organization_id=ctx.org_id, commit=False)
    db.delete(ioc)
    db.commit()


def bulk_import(db: Session, ctx: TenantContext, text: str, ioc_type: str | None, verdict: Verdict, tags="",
                description: str = "", on_watchlist: bool = False, expires_in_days: int | None = None) -> dict:
    # "# ..." comments start a line or follow whitespace (so URL fragments like /#a survive).
    without_comments = re.sub(r"(^|\s)#.*$", "", text or "", flags=re.M)
    tokens = [t for t in re.split(r"[\s,;]+", without_comments) if t.strip()]
    if not tokens:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Paste at least one indicator.")
    if len(tokens) > MAX_IMPORT:
        raise HTTPException(413, f"At most {MAX_IMPORT} indicators per import.")
    parsed, errors, seen, invalid = [], [], set(), 0
    for tok in tokens:
        try:
            t, value = detect(tok, ioc_type)
        except tia.InvalidIndicatorError as exc:
            invalid += 1
            if len(errors) < 20:
                errors.append({"value": tok[:200], "error": str(exc)})
            continue
        key = value_key(t, value)
        if key not in seen:
            seen.add(key)
            parsed.append((t, value, key))
    existing = {i.value_key: i for i in db.query(Ioc).filter(
        Ioc.organization_id == ctx.org_id, Ioc.value_key.in_([k for _, _, k in parsed]))} if parsed else {}
    new = [p for p in parsed if p[2] not in existing]
    _assert_capacity(db, ctx.org_id, len(new))
    tag_str = clean_tags(tags)
    for t, value, key in new:
        db.add(Ioc(organization_id=ctx.org_id, ioc_type=t, value=value, value_key=key, verdict=verdict,
                   source="import", tags=tag_str, description=(description or "")[:4000], on_watchlist=on_watchlist,
                   expires_at=_expiry_from(expires_in_days, t), created_by=ctx.user_id))
    for ioc in existing.values():
        ioc.verdict = verdict
        ioc.source = "import" if ioc.source == "lookup" else ioc.source
        ioc.tags = clean_tags(ioc.tags.split(",") + tag_str.split(","))
        ioc.on_watchlist = ioc.on_watchlist or on_watchlist
        ioc.expires_at = _expiry_from(expires_in_days, ioc.ioc_type)
    record_audit_log(db, ctx.user_id, "intel.iocs_imported",
                     details=f"{len(new)} new, {len(existing)} updated, {invalid} invalid, verdict {verdict.value}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    return {"created": len(new), "updated": len(existing), "invalid": invalid, "errors": errors}


# --------------------------------------------------------------------------
# queries
# --------------------------------------------------------------------------

def is_active(ioc: Ioc, now: datetime | None = None) -> bool:
    return ioc.expires_at is None or _aware(ioc.expires_at) > (now or _now())


def list_query(db: Session, org_id, *, q=None, ioc_type=None, verdict=None, watchlist=None, state=None, tag=None):
    query = db.query(Ioc).filter(Ioc.organization_id == org_id)
    now = _now()
    if ioc_type:
        query = query.filter(Ioc.ioc_type == LookupType(ioc_type))
    if verdict:
        query = query.filter(Ioc.verdict == Verdict(verdict))
    if watchlist is not None:
        query = query.filter(Ioc.on_watchlist.is_(watchlist))
    if state == "active":
        query = query.filter(or_(Ioc.expires_at.is_(None), Ioc.expires_at > now))
    elif state == "expired":
        query = query.filter(Ioc.expires_at.isnot(None), Ioc.expires_at <= now)
    if tag:
        query = query.filter(or_(Ioc.tags == tag, Ioc.tags.like(f"{tag},%"), Ioc.tags.like(f"%,{tag}"),
                                 Ioc.tags.like(f"%,{tag},%")))
    if q:
        like = f"%{q.lower()}%"
        query = query.filter(or_(func.lower(Ioc.value).like(like), func.lower(Ioc.description).like(like),
                                 Ioc.tags.like(like)))
    return query


def summary(db: Session, org_id) -> dict:
    now = _now()
    base = db.query(Ioc).filter(Ioc.organization_id == org_id)
    by_verdict = dict(base.with_entities(Ioc.verdict, func.count(Ioc.id)).group_by(Ioc.verdict).all())
    return {
        "total": sum(by_verdict.values()),
        "by_verdict": {getattr(k, "value", k): v for k, v in by_verdict.items()},
        "watchlist": base.filter(Ioc.on_watchlist.is_(True)).count(),
        "expired": base.filter(Ioc.expires_at.isnot(None), Ioc.expires_at <= now).count(),
        "hits_7d": base.filter(Ioc.last_hit_at >= now - timedelta(days=7)).count(),
    }


# --------------------------------------------------------------------------
# SIEM matching
# --------------------------------------------------------------------------

def _domain_suffixes(domain: str) -> list[str]:
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def siem_candidates(field: str, value: str) -> list[tuple[str, str]]:
    """(value_key, matched indicator value) pairs to look up for one event field."""
    if field in ("src_ip", "dst_ip"):
        return [(value_key(LookupType.IP, value), value)]
    if field == "file_hash":
        return [(value_key(LookupType.HASH, value), value)]
    if field == "domain":
        return [(value_key(LookupType.DOMAIN, d), d) for d in _domain_suffixes(value)[:10]]
    return []


def matching_iocs(db: Session, org_id, keys: list[str]) -> dict[str, Ioc]:
    """Active alerting indicators among the given value_keys."""
    if not keys:
        return {}
    now = _now()
    rows = db.query(Ioc).filter(
        Ioc.organization_id == org_id, Ioc.value_key.in_(keys[:2000]), Ioc.verdict != Verdict.CLEAN,
        or_(Ioc.verdict == Verdict.MALICIOUS, Ioc.on_watchlist.is_(True)),
        or_(Ioc.expires_at.is_(None), Ioc.expires_at > now),
    ).all()
    return {r.value_key: r for r in rows}


def record_hit(ioc: Ioc, count_: int, when: datetime) -> None:
    ioc.hit_count = (ioc.hit_count or 0) + count_
    if ioc.last_hit_at is None or _aware(ioc.last_hit_at) < when:
        ioc.last_hit_at = when
