"""
SIEM pipeline (Phase 4.3): ingest keys, ingestion, detection, triage,
demo data and retention.

Detection runs synchronously after each ingested batch (<= 500 events):
match/IOC rules look at the batch; window rules (threshold/distinct/
sequence) query the organization's stored events for the groups that
appear in the batch. Demo and real data are never mixed in a window.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import secrets
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core import tenant_barrier
from app.core.config import settings
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.organization import Organization
from app.models.siem import SiemAlert, SiemAlertStatus, SiemEvent, SiemIngestKey, SiemRuleSetting
from app.models.threat_intel import Verdict
from app.services import siem_normalize
from app.services.audit_log import record_audit_log
from app.services.notifications import alert_raised
from app.services.siem_rules import RULES, RULES_BY_ID, matches

KEY_PREFIX = "cgk_"
MAX_BATCH = 500
MAX_SAMPLES = 20
MAX_GROUPS_PER_RULE = 200
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
OPEN_STATUSES = (SiemAlertStatus.NEW, SiemAlertStatus.ACKNOWLEDGED)
ALERT_TRANSITIONS = {
    SiemAlertStatus.NEW: {SiemAlertStatus.ACKNOWLEDGED, SiemAlertStatus.RESOLVED, SiemAlertStatus.FALSE_POSITIVE},
    SiemAlertStatus.ACKNOWLEDGED: {SiemAlertStatus.NEW, SiemAlertStatus.RESOLVED, SiemAlertStatus.FALSE_POSITIVE},
    SiemAlertStatus.RESOLVED: {SiemAlertStatus.NEW},
    SiemAlertStatus.FALSE_POSITIVE: {SiemAlertStatus.NEW},
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


# --------------------------------------------------------------------------
# ingest keys
# --------------------------------------------------------------------------

def create_key(db: Session, ctx: TenantContext, name: str) -> tuple[SiemIngestKey, str]:
    from app.services import plan_service

    plan_service.assert_can_add_ingest_key(db, ctx.org_id)
    prefix = secrets.token_hex(4)
    raw = f"{KEY_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"
    key = SiemIngestKey(organization_id=ctx.org_id, name=name.strip()[:120], prefix=prefix, key_hash=_hash(raw),
                        created_by=ctx.user_id)
    db.add(key)
    record_audit_log(db, ctx.user_id, "siem.ingest_key_created", details=f"{key.name} ({KEY_PREFIX}{prefix}_...)",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(key)
    return key, raw


def list_keys(db: Session, ctx: TenantContext) -> list[SiemIngestKey]:
    return (db.query(SiemIngestKey).filter(SiemIngestKey.organization_id == ctx.org_id)
            .order_by(SiemIngestKey.created_at.desc()).all())


def revoke_key(db: Session, ctx: TenantContext, key_id) -> SiemIngestKey:
    key = get_owned_or_404(db, SiemIngestKey, key_id, ctx, "Ingest key")
    if key.revoked_at is None:
        key.revoked_at = _now()
        record_audit_log(db, ctx.user_id, "siem.ingest_key_revoked", details=f"{key.name} ({KEY_PREFIX}{key.prefix}_...)",
                         organization_id=ctx.org_id, commit=False)
        db.commit()
        db.refresh(key)
    return key


def authenticate_key(db: Session, raw: str | None) -> SiemIngestKey:
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or revoked ingest key.")
    raw = (raw or "").strip()
    if not raw.startswith(KEY_PREFIX) or len(raw) > 200 or raw.count("_") < 2:
        raise invalid
    prefix = raw[len(KEY_PREFIX):].split("_", 1)[0]
    key = db.query(SiemIngestKey).filter(SiemIngestKey.prefix == prefix).first()
    if key is None or key.revoked_at is not None or not hmac.compare_digest(key.key_hash, _hash(raw)):
        raise invalid
    tenant_barrier.enter(db, key.organization_id)
    now = _now()
    if key.last_used_at is None or _aware(key.last_used_at) < now - timedelta(seconds=60):
        key.last_used_at = now
        db.commit()
    return key


# --------------------------------------------------------------------------
# ingestion
# --------------------------------------------------------------------------

def events_today(db: Session, org_id) -> int:
    start = _now().replace(hour=0, minute=0, second=0, microsecond=0)
    return db.query(func.count(SiemEvent.id)).filter(
        SiemEvent.organization_id == org_id, SiemEvent.received_at >= start, SiemEvent.is_demo.is_(False)
    ).scalar()


def ingest(db: Session, org_id, fmt: str, records: list, *, source: str = "", key_id=None,
           is_demo: bool = False, device_id=None, default_host: str | None = None) -> dict:
    from app.services import plan_service

    if fmt not in siem_normalize.FORMATS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            f"Unknown format. Use one of: {', '.join(siem_normalize.FORMATS)}.")
    records = siem_normalize.expand(fmt, records)
    if not records:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "No events in the batch.")
    if len(records) > MAX_BATCH:
        raise HTTPException(413, f"At most {MAX_BATCH} events per request.")
    if not is_demo:
        plan_service.assert_siem_capacity(db, org_id, events_today(db, org_id), len(records))

    received = _now()
    rows, errors = [], []
    for i, record in enumerate(records):
        try:
            data = siem_normalize.normalize(fmt, record, received)
        except ValueError as exc:
            if len(errors) < 20:
                errors.append({"index": i, "error": str(exc)[:200]})
            continue
        if default_host and not data.get("host"):
            data["host"] = default_host[:255]
        row = SiemEvent(organization_id=org_id, ingest_key_id=key_id, device_id=device_id, received_at=received,
                        source=source[:120], source_type=fmt, is_demo=is_demo, **data)
        db.add(row)
        rows.append(row)
    db.commit()
    result = detect(db, org_id, rows, is_demo=is_demo) if rows else {"alerts_created": 0, "alerts_updated": 0}
    return {"accepted": len(rows), "rejected": len(records) - len(rows), "errors": errors, **result}


# --------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------

def _as_dict(e: SiemEvent) -> dict:
    return {k: getattr(e, k) for k in ("category", "action", "outcome", "severity", "user_name", "src_ip", "dst_ip",
                                       "dst_port", "protocol", "host", "domain", "file_hash")}


def _group(rule: dict, ev: dict) -> tuple | None:
    values = tuple(ev.get(f) for f in rule["group_by"])
    return None if any(v is None for v in values) else values


def enabled_rules(db: Session, org_id) -> list[dict]:
    disabled = {r.rule_id for r in db.query(SiemRuleSetting).filter(
        SiemRuleSetting.organization_id == org_id, SiemRuleSetting.enabled.is_(False))}
    return [r for r in RULES if r["id"] not in disabled]


def _where_filter(q, where: dict):
    for key, expected in where.items():
        col = getattr(SiemEvent, key, None)
        if col is None:
            continue
        q = q.filter(col.in_(expected)) if isinstance(expected, list) else q.filter(col == expected)
    return q


def _raise(db: Session, org_id, rule: dict, group: tuple, events: list[SiemEvent], *, is_demo: bool,
           count: int | None = None, detail: str = "", severity: str | None = None) -> str:
    """Create an alert or merge into the open one for this rule+group. Returns 'created'|'updated'."""
    labels = rule["group_by"]
    group_label = ", ".join(f"{k}={v}" for k, v in zip(labels, group))
    dedup = _hash(f"{rule['id']}|{'|'.join(str(g) for g in group)}|{int(is_demo)}")
    now = _now()
    newest = max((_aware(e.event_time) for e in events), default=now)
    first = min((_aware(e.event_time) for e in events), default=now)
    ids = [str(e.id) for e in events]
    existing = (
        db.query(SiemAlert)
        .filter(SiemAlert.organization_id == org_id, SiemAlert.dedup_key == dedup,
                SiemAlert.status.in_(OPEN_STATUSES),
                SiemAlert.last_seen_at >= now - timedelta(seconds=rule.get("suppress", 3600)))
        .order_by(SiemAlert.last_seen_at.desc()).first()
    )
    sample = events[-1]
    if existing:
        merged = (json.loads(existing.sample_event_ids or "[]") + ids)[-MAX_SAMPLES:]
        existing.sample_event_ids = json.dumps(merged)
        existing.event_count = max(existing.event_count + len(events), count or 0)
        existing.last_seen_at = max(_aware(existing.last_seen_at), newest)
        if severity and SEV_RANK[severity] > SEV_RANK.get(existing.severity, 0):
            previous, existing.severity = existing.severity, severity
            alert_raised(db, existing, rule["name"], previous)
        return "updated"
    alert = SiemAlert(
        organization_id=org_id, rule_id=rule["id"], title=f"{rule['name']}: {group_label}"[:255],
        description=(rule["description"] + (f" {detail}" if detail else ""))[:4000],
        severity=severity or rule["severity"], status=SiemAlertStatus.NEW, dedup_key=dedup,
        group_label=group_label[:500], event_count=count or len(events), src_ip=sample.src_ip,
        user_name=sample.user_name, host=sample.host, sample_event_ids=json.dumps(ids[-MAX_SAMPLES:]),
        first_seen_at=first, last_seen_at=newest, is_demo=is_demo,
    )
    db.add(alert)
    alert_raised(db, alert, rule["name"])
    return "created"


def _window_query(db: Session, org_id, rule: dict, where: dict, group: tuple, end: datetime, is_demo: bool):
    q = db.query(SiemEvent).filter(
        SiemEvent.organization_id == org_id, SiemEvent.is_demo.is_(is_demo),
        SiemEvent.event_time >= end - timedelta(seconds=rule["window"]), SiemEvent.event_time <= end,
    )
    q = _where_filter(q, where)
    for field, value in zip(rule["group_by"], group):
        q = q.filter(getattr(SiemEvent, field) == value)
    return q


def detect(db: Session, org_id, events: list[SiemEvent], *, is_demo: bool = False) -> dict:
    stats = {"alerts_created": 0, "alerts_updated": 0}

    def tally(outcome: str) -> None:
        stats["alerts_created" if outcome == "created" else "alerts_updated"] += 1

    evs = [(e, _as_dict(e)) for e in events]
    for rule in enabled_rules(db, org_id):
        kind = rule["type"]
        if kind == "match":
            groups: dict[tuple, list] = defaultdict(list)
            for e, d in evs:
                if matches(rule["where"], d):
                    groups[tuple(d.get(f) or "-" for f in rule["group_by"])].append(e)
            for group, hits in list(groups.items())[:MAX_GROUPS_PER_RULE]:
                tally(_raise(db, org_id, rule, group, hits, is_demo=is_demo,
                             severity=max((h.severity for h in hits), key=lambda s: SEV_RANK.get(s, 0))
                             if rule["id"] == "admin_granted" or rule.get("severity_from_event") else None,
                             detail=hits[-1].message[:500] if rule.get("severity_from_event") or
                             rule["id"] == "large_outbound_transfer" else ""))
        elif kind in ("threshold", "distinct"):
            groups = defaultdict(list)
            for e, d in evs:
                if matches(rule["where"], d):
                    g = _group(rule, d)
                    if g:
                        groups[g].append(e)
            for group, hits in list(groups.items())[:MAX_GROUPS_PER_RULE]:
                end = max(_aware(h.event_time) for h in hits)
                q = _window_query(db, org_id, rule, rule["where"], group, end, is_demo)
                if kind == "threshold":
                    n = q.count()
                    detail = f"{n} matching events in {rule['window'] // 60} minutes."
                else:
                    col = getattr(SiemEvent, rule["distinct"])
                    n = q.filter(col.isnot(None)).with_entities(func.count(func.distinct(col))).scalar()
                    detail = f"{n} distinct {rule['distinct'].replace('_', ' ')}s in {rule['window'] // 60} minutes."
                if n >= rule["count"]:
                    tally(_raise(db, org_id, rule, group, hits, is_demo=is_demo, count=n if kind == "threshold" else None,
                                 detail=detail))
        elif kind == "sequence":
            for e, d in evs:
                if not matches(rule["then"], d):
                    continue
                g = _group(rule, d)
                if not g:
                    continue
                end = _aware(e.event_time)
                fails = _window_query(db, org_id, rule, rule["first"], g, end, is_demo).count()
                if fails >= rule["count"]:
                    tally(_raise(db, org_id, rule, g, [e], is_demo=is_demo, count=fails + 1,
                                 detail=f"{fails} failures before the successful login."))
        elif kind == "ioc":
            from app.services import ioc_service

            # value_key -> (indicator value, events); domains also try their parent domains.
            wanted: dict[str, tuple[str, list]] = {}
            for e, d in evs:
                for field in ("src_ip", "dst_ip", "domain", "file_hash"):
                    if d.get(field):
                        for key, matched in ioc_service.siem_candidates(field, d[field].lower()):
                            wanted.setdefault(key, (matched, []))[1].append(e)
            hits = ioc_service.matching_iocs(db, org_id, list(wanted))
            for key, ioc in list(hits.items())[:MAX_GROUPS_PER_RULE]:
                matched, hit_events = wanted[key]
                malicious = ioc.verdict == Verdict.MALICIOUS
                label = ", ".join(t for t in (ioc.tags or "").split(",") if t)
                detail = (f"Indicator: {ioc.value} ({ioc.ioc_type.value}, "
                          f"{'malicious' if malicious else 'watchlist, ' + ioc.verdict.value}"
                          f"{', score ' + str(ioc.score) if ioc.score else ''}{', tags: ' + label if label else ''})."
                          + (f" Matched {matched} as a subdomain." if matched != ioc.value else ""))
                tally(_raise(db, org_id, rule, (ioc.value,), hit_events, is_demo=is_demo, detail=detail,
                             severity=None if malicious else "medium"))
                if not is_demo:
                    ioc_service.record_hit(ioc, len(hit_events), max(_aware(h.event_time) for h in hit_events))
    db.commit()
    return stats


# --------------------------------------------------------------------------
# triage
# --------------------------------------------------------------------------

def change_alert_status(db: Session, ctx: TenantContext, alert_id, to: SiemAlertStatus, note: str = "") -> SiemAlert:
    alert = get_owned_or_404(db, SiemAlert, alert_id, ctx, "Alert")
    if to == alert.status:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Alert is already {to.value}.")
    if to not in ALERT_TRANSITIONS[alert.status]:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Cannot change an alert from {alert.status.value} to {to.value}.")
    note = (note or "").strip()
    if to == SiemAlertStatus.FALSE_POSITIVE and len(note) < 5:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Explain why this is a false positive (at least 5 characters).")
    old = alert.status
    alert.status = to
    alert.status_note = note[:4000]
    alert.status_changed_by = ctx.user_id
    alert.resolved_at = _now() if to in (SiemAlertStatus.RESOLVED, SiemAlertStatus.FALSE_POSITIVE) else None
    record_audit_log(db, ctx.user_id, "siem.alert_status_changed",
                     details=f"{alert.id} {alert.rule_id} {old.value}->{to.value} {note[:200]}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(alert)
    return alert


def alert_to_incident(db: Session, ctx: TenantContext, alert_id):
    from app.models.incident import IncidentSeverity
    from app.services.incident_service import new_incident

    alert = get_owned_or_404(db, SiemAlert, alert_id, ctx, "Alert")
    if alert.incident_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "This alert is already linked to an incident.")
    sev = alert.severity if alert.severity in ("low", "medium", "high", "critical") else "low"
    prefix = "[DEMO DATA] " if alert.is_demo else ""
    incident = new_incident(
        ctx, title=f"{prefix}{alert.title}"[:255],
        description=(f"Created from SIEM alert {alert.id} (rule {alert.rule_id}).\n\n{alert.description}\n\n"
                     f"Group: {alert.group_label}\nEvents: {alert.event_count}\n"
                     f"First seen: {alert.first_seen_at}\nLast seen: {alert.last_seen_at}"),
        severity=IncidentSeverity(sev), source_type="siem_alert", source_id=str(alert.id),
    )
    db.add(incident)
    db.flush()
    alert.incident_id = incident.id
    if alert.status == SiemAlertStatus.NEW:
        alert.status = SiemAlertStatus.ACKNOWLEDGED
        alert.status_changed_by = ctx.user_id
    record_audit_log(db, ctx.user_id, "siem.alert_escalated", details=f"alert {alert.id} -> incident {incident.id}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(alert)
    return alert, incident


def set_rule_enabled(db: Session, ctx: TenantContext, rule_id: str, enabled: bool) -> None:
    if rule_id not in RULES_BY_ID:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found.")
    row = db.query(SiemRuleSetting).filter(SiemRuleSetting.organization_id == ctx.org_id,
                                           SiemRuleSetting.rule_id == rule_id).first()
    if row is None:
        row = SiemRuleSetting(organization_id=ctx.org_id, rule_id=rule_id)
        db.add(row)
    row.enabled = enabled
    row.updated_by = ctx.user_id
    record_audit_log(db, ctx.user_id, "siem.rule_toggled", details=f"{rule_id} enabled={enabled}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()


# --------------------------------------------------------------------------
# demo data (never in production) and retention
# --------------------------------------------------------------------------

def demo_allowed() -> bool:
    return not settings.is_production


def seed_demo(db: Session, ctx: TenantContext) -> dict:
    """Generate clearly flagged demonstration events through the real pipeline."""
    if not demo_allowed():
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Demo data is disabled in production.")
    # Demo data only, not security-relevant: a non-cryptographic RNG is fine.
    rng = random.Random()  # nosec B311
    now = _now()

    def ts(minutes_ago: float) -> str:
        return (now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")

    attacker, sprayer = "203.0.113.66", "198.51.100.23"
    lines = []
    for i in range(12):
        lines.append(f"{ts(20 - i * 0.5)} demo-web-01 sshd[{4100 + i}]: Failed password for root from {attacker} port {40000 + i} ssh2")
    lines.append(f"{ts(13)} demo-web-01 sshd[4199]: Accepted password for root from {attacker} port 40100 ssh2")
    for i, user in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan"]):
        lines.append(f"{ts(30 - i)} demo-web-02 sshd[{5100 + i}]: Failed password for invalid user {user} from {sprayer} port {50000 + i} ssh2")
    for i in range(25):
        user = rng.choice(["deploy", "ops", "backup"])
        lines.append(f"{ts(rng.uniform(1, 120))} demo-web-0{rng.randint(1, 3)} sshd[{6000 + i}]: Accepted publickey for {user} from 10.20.0.{rng.randint(2, 40)} port 22 ssh2")
    lines.append(f"{ts(9)} demo-web-01 useradd[7001]: new user: name=svc-backup, UID=1002, GID=1002")
    lines.append(f"{ts(8)} demo-web-01 usermod[7002]: add 'svc-backup' to group 'sudo'")
    result_linux = ingest(db, ctx.org_id, "linux_auth", lines, source="DEMO DATA linux", is_demo=True)

    windows = [{"EventID": 1102, "Computer": "DEMO-DC01", "TimeCreated": (now - timedelta(minutes=5)).isoformat(),
                "SubjectUserName": "temp-admin"}]
    windows += [{"EventID": 4624, "Computer": "DEMO-DC01", "TargetUserName": rng.choice(["jdoe", "asmith"]),
                 "IpAddress": f"10.20.1.{rng.randint(2, 60)}",
                 "TimeCreated": (now - timedelta(minutes=rng.uniform(1, 90))).isoformat()} for _ in range(15)]
    result_win = ingest(db, ctx.org_id, "windows_security", windows, source="DEMO DATA windows", is_demo=True)

    dns = [{"category": "dns", "query": q, "src_ip": "10.20.0.31", "timestamp": (now - timedelta(minutes=m)).isoformat()}
           for q, m in [("kq3v9x7zt2mf8w.example", 4), ("updates.example.com", 6), ("xjwpqmbzrtyv.example", 3)]]
    result_dns = ingest(db, ctx.org_id, "json", dns, source="DEMO DATA dns", is_demo=True)

    record_audit_log(db, ctx.user_id, "siem.demo_seeded", details="DEMO DATA generated", organization_id=ctx.org_id)
    total = {k: result_linux[k] + result_win[k] + result_dns[k] for k in ("accepted", "alerts_created", "alerts_updated")}
    return total


def delete_demo(db: Session, ctx: TenantContext) -> dict:
    alerts = db.query(SiemAlert).filter(SiemAlert.organization_id == ctx.org_id, SiemAlert.is_demo.is_(True)).delete(
        synchronize_session=False)
    events = db.query(SiemEvent).filter(SiemEvent.organization_id == ctx.org_id, SiemEvent.is_demo.is_(True)).delete(
        synchronize_session=False)
    record_audit_log(db, ctx.user_id, "siem.demo_deleted", details=f"{events} events, {alerts} alerts",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    return {"events_deleted": events, "alerts_deleted": alerts}


def purge_expired(db: Session) -> int:
    """Delete events older than each organization's plan retention. Returns rows deleted."""
    from app.core.plans import get_plan

    deleted = 0
    for org_id, plan_code in db.query(Organization.id, Organization.plan):
        days = get_plan(plan_code).siem_retention_days
        if days is None:
            continue
        deleted += db.query(SiemEvent).filter(
            SiemEvent.organization_id == org_id, SiemEvent.received_at < _now() - timedelta(days=days)
        ).delete(synchronize_session=False)
    db.commit()
    return deleted


def overview(db: Session, ctx: TenantContext) -> dict:
    from app.services import plan_service

    since = _now() - timedelta(hours=24)
    base = db.query(SiemEvent).filter(SiemEvent.organization_id == ctx.org_id)
    by_cat = dict(base.filter(SiemEvent.received_at >= since).with_entities(SiemEvent.category, func.count(SiemEvent.id))
                  .group_by(SiemEvent.category).all())
    open_alerts = db.query(SiemAlert.severity, func.count(SiemAlert.id)).filter(
        SiemAlert.organization_id == ctx.org_id, SiemAlert.status.in_(OPEN_STATUSES)).group_by(SiemAlert.severity).all()
    plan = plan_service.plan_for(db, ctx.org_id)
    return {
        "events_24h": sum(by_cat.values()),
        "events_24h_by_category": by_cat,
        "open_alerts_by_severity": dict(open_alerts),
        "active_sources": db.query(func.count(SiemIngestKey.id)).filter(
            SiemIngestKey.organization_id == ctx.org_id, SiemIngestKey.revoked_at.is_(None)).scalar(),
        "has_demo_data": db.query(SiemEvent.id).filter(SiemEvent.organization_id == ctx.org_id,
                                                       SiemEvent.is_demo.is_(True)).first() is not None,
        "demo_allowed": demo_allowed(),
        "events_today": events_today(db, ctx.org_id),
        "events_per_day_limit": plan.siem_events_per_day,
        "retention_days": plan.siem_retention_days,
    }


def new_id() -> uuid.UUID:
    return uuid.uuid4()
