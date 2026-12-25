"""
Every figure about an organization's security in one place (Phase 5.4).

The dashboard, analytics, reports and the AI assistant all count here, so they cannot disagree.

* Problems are counted once (vulnerabilities), not once per scan that saw them.
* SIEM alerts are the organization's own ones; demo data never counts.
* The score is the average of the latest scan of each active asset, and None when nothing was scanned.
* A figure is None when the person's role may not read that module, so it can never look like a zero.
* Periods are rolling: "7 days" is exactly the last 168 hours, compared with the 168 hours before.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import Integer, case, cast, extract, func, or_
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext
from app.models.asset import Asset, AssetStatus
from app.models.endpoint import Device
from app.models.incident import ActionStatus, Incident, IncidentAction
from app.models.scan import FindingSeverity, Scan, ScanStatus
from app.models.siem import SiemAlert
from app.models.vulnerability import Vulnerability, VulnStatus
from app.services.endpoint_service import device_status
from app.services.incident_actions import KINDS as ACTIONS
from app.services.incident_service import FINISHED
from app.services.siem_pipeline import OPEN_STATUSES
from app.services.vuln_service import ACTIVE

# range -> (number of steps in the chart, length of one step)
RANGES = {
    "24h": (24, timedelta(hours=1)),
    "7d": (28, timedelta(hours=6)),
    "30d": (30, timedelta(days=1)),
    "90d": (90, timedelta(days=1)),
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
SHOWN = 3  # records named per group; the count covers all of them


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# building blocks
# --------------------------------------------------------------------------

def alerts(db: Session, org_id):
    return db.query(SiemAlert).filter(SiemAlert.organization_id == org_id, SiemAlert.is_demo.is_(False))


def open_alerts(db: Session, org_id):
    return alerts(db, org_id).filter(SiemAlert.status.in_(OPEN_STATUSES))


def incidents(db: Session, org_id):
    return db.query(Incident).filter(Incident.organization_id == org_id)


def open_incidents(db: Session, org_id):
    return incidents(db, org_id).filter(Incident.status.not_in(FINISHED))


def vulnerabilities(db: Session, org_id):
    return db.query(Vulnerability).filter(Vulnerability.organization_id == org_id)


def open_vulnerabilities(db: Session, org_id):
    return vulnerabilities(db, org_id).filter(Vulnerability.status.in_(ACTIVE))


def by_severity(query, column) -> dict[str, int]:
    """All levels in order, the empty ones too."""
    found = {getattr(level, "value", level): n for level, n in
             query.with_entities(column, func.count()).group_by(column)}
    return {level: found.get(level, 0) for level in SEVERITIES}


SCANNED = func.coalesce(Scan.completed_at, Scan.started_at)


def completed_scans(db: Session, org_id):
    return db.query(Scan).filter(Scan.organization_id == org_id, Scan.status == ScanStatus.COMPLETED)


def latest_scores(db: Session, org_id, before: datetime | None = None) -> dict:
    """asset id -> its latest completed scan (id, target_url, score)."""
    order = func.row_number().over(partition_by=Scan.asset_id, order_by=(SCANNED.desc(), Scan.id)).label("place")
    query = completed_scans(db, org_id).join(Asset, Asset.id == Scan.asset_id).filter(
        Asset.organization_id == org_id, Asset.status == AssetStatus.ACTIVE, Scan.security_score.is_not(None))
    if before is not None:
        query = query.filter(SCANNED < before)
    ranked = query.with_entities(Scan.asset_id, Scan.id, Scan.target_url, Scan.security_score, order).subquery()
    return {r.asset_id: r for r in db.query(ranked).filter(ranked.c.place == 1)}


def average(values) -> int | None:
    values = list(values)
    return round(sum(values) / len(values)) if values else None


def score(db: Session, org_id, since: datetime | None = None) -> dict:
    latest = latest_scores(db, org_id)
    lowest = min(latest.values(), key=lambda r: (r.security_score, r.target_url), default=None)
    change = None
    if since is not None:
        # Only sites that already had a result then: a newly added site is not an improvement or a decline.
        old = latest_scores(db, org_id, before=since)
        both = [a for a in latest if a in old]
        if both:
            change = average(latest[a].security_score for a in both) - average(old[a].security_score for a in both)
    return {"value": average(r.security_score for r in latest.values()), "sites": len(latest), "change": change,
            "lowest": {"id": lowest.id, "target_url": lowest.target_url, "score": lowest.security_score}
            if lowest else None}


def _steps(db: Session, query, column, start: datetime, size: timedelta, n: int) -> list[int]:
    """How many rows fall into each of n steps from `start`."""
    position = (extract("epoch", column) - int(start.timestamp())) / int(size.total_seconds())
    # PostgreSQL rounds when it casts; SQLite (tests) already divides whole numbers.
    step = func.floor(position) if db.get_bind().dialect.name == "postgresql" else cast(position, Integer)
    counts = [0] * n
    for index, amount in query.filter(column >= start, column < start + size * n).with_entities(
            step.label("step"), func.count()).group_by("step"):
        counts[min(max(int(index), 0), n - 1)] += amount
    return counts


# --------------------------------------------------------------------------
# what needs attention now
# --------------------------------------------------------------------------

def _group(kind: str, page: str, count: int, items: list[dict]) -> dict:
    return {"kind": kind, "page": page, "count": count, "items": items}


def _item(record_id, title: str, severity=None, time: datetime | None = None) -> dict:
    return {"id": record_id, "title": title, "severity": getattr(severity, "value", severity), "time": time}


def attention(db: Session, ctx: TenantContext) -> list[dict]:
    """Things to act on, whatever period is chosen. Only groups the role may read, and only if there is something."""
    org_id, now, groups = ctx.org_id, _now(), []
    if ctx.has(P.VULNS_READ):
        query = open_vulnerabilities(db, org_id).filter(
            or_(Vulnerability.severity == FindingSeverity.CRITICAL, Vulnerability.known_exploited.is_(True)))
        rows = query.order_by(Vulnerability.known_exploited.desc(), Vulnerability.first_seen_at, Vulnerability.id)
        groups.append(_group("critical_vulnerabilities", "vulnerabilities", query.count(),
                             [_item(v.id, v.title, v.severity, v.first_seen_at) for v in rows.limit(SHOWN)]))
    if ctx.has(P.SIEM_READ):
        query = open_alerts(db, org_id).filter(SiemAlert.severity.in_(("critical", "high")))
        rows = query.order_by(case((SiemAlert.severity == "critical", 0), else_=1), SiemAlert.created_at.desc(),
                              SiemAlert.id)
        groups.append(_group("serious_alerts", "siem", query.count(),
                             [_item(a.id, a.title, a.severity, a.created_at) for a in rows.limit(SHOWN)]))
    if ctx.has(P.INCIDENTS_READ):
        query = open_incidents(db, org_id).filter(Incident.due_at < now)
        rows = query.order_by(Incident.due_at, Incident.id)
        groups.append(_group("overdue_incidents", "incidents", query.count(),
                             [_item(i.id, i.title, i.severity, i.due_at) for i in rows.limit(SHOWN)]))
    if ctx.has(P.INCIDENTS_READ) and ctx.has(P.INCIDENTS_APPROVE):
        groups.append(_approvals(db, ctx))
    if ctx.has(P.ENDPOINTS_READ):
        devices = [d for d in db.query(Device).filter(Device.organization_id == org_id, Device.revoked_at.is_(None))
                   .order_by(Device.last_seen_at, Device.id) if device_status(d, now) == "offline"]
        groups.append(_group("offline_devices", "endpoints", len(devices),
                             [_item(d.id, d.display_name or d.hostname, None, d.last_seen_at) for d in devices[:SHOWN]]))
    return [g for g in groups if g["count"]]


def _approvals(db: Session, ctx: TenantContext) -> dict:
    """Requests this person may decide on, by the same rules as the approval itself."""
    allowed = [kind for kind, (_, _, needed) in ACTIONS.items() if needed is None or ctx.has(needed)]
    query = db.query(IncidentAction, Incident).join(Incident, Incident.id == IncidentAction.incident_id).filter(
        IncidentAction.organization_id == ctx.org_id, Incident.organization_id == ctx.org_id,
        IncidentAction.status == ActionStatus.PENDING, IncidentAction.kind.in_(allowed))
    if ctx.organization.two_person_actions:
        query = query.filter(IncidentAction.requested_by != ctx.user_id)
    closing = incidents(db, ctx.org_id).filter(Incident.close_requested_by.is_not(None),
                                               Incident.close_requested_by != ctx.user_id)
    items = [_item(i.id, f"{ACTIONS[a.kind][0]}: {i.title}", i.severity, a.requested_at) for a, i in
             query.order_by(IncidentAction.requested_at, IncidentAction.id).limit(SHOWN)]
    items += [_item(i.id, f"Close: {i.title}", i.severity, i.close_requested_at) for i in
              closing.order_by(Incident.close_requested_at, Incident.id).limit(SHOWN)]
    return _group("approvals", "incidents", query.count() + closing.count(), items[:SHOWN])


# --------------------------------------------------------------------------
# dashboard
# --------------------------------------------------------------------------

def dashboard(db: Session, ctx: TenantContext, period: str) -> dict:
    n, size = RANGES[period]
    now, org_id = _now(), ctx.org_id
    start = now.replace(microsecond=0) + timedelta(seconds=1) - size * n  # the newest records are included
    before = start - size * n
    vulns = vulnerabilities(db, org_id)
    sources = {
        "alerts": (P.SIEM_READ, alerts(db, org_id), SiemAlert.created_at),
        "incidents": (P.INCIDENTS_READ, incidents(db, org_id), Incident.created_at),
        "vulnerabilities": (P.VULNS_READ, vulns, Vulnerability.first_seen_at),
        "fixed": (P.VULNS_READ, vulns.filter(Vulnerability.status.in_((VulnStatus.FIXED, VulnStatus.VERIFIED))),
                  Vulnerability.resolved_at),
        "scans": (P.SCANS_READ, completed_scans(db, org_id), SCANNED),
    }
    counts, series = {}, {}
    for name, (permission, query, column) in sources.items():
        both = _steps(db, query, column, before, size, 2 * n) if ctx.has(permission) else None
        series[name] = both and both[n:]
        counts[name] = both and {"now": sum(both[n:]), "before": sum(both[:n])}
    lines = ("alerts", "incidents", "vulnerabilities")
    return {
        "range": period, "start": start, "end": start + size * n, "step_hours": int(size.total_seconds()) // 3600,
        "score": score(db, org_id, start) if ctx.has(P.SCANS_READ) else None,
        "counts": counts,
        "trend": [{"start": start + size * i, **{k: series[k] and series[k][i] for k in lines}} for i in range(n)],
        "open": {
            "vulnerabilities": by_severity(open_vulnerabilities(db, org_id), Vulnerability.severity)
            if ctx.has(P.VULNS_READ) else None,
            "alerts": by_severity(open_alerts(db, org_id), SiemAlert.severity) if ctx.has(P.SIEM_READ) else None,
            "incidents": by_severity(open_incidents(db, org_id), Incident.severity)
            if ctx.has(P.INCIDENTS_READ) else None,
        },
        "attention": attention(db, ctx),
    }
