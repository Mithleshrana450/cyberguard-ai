"""
Chooses the records an answer may use (Phase 5.3).

The server chooses, never the AI: only this organization, only modules the person's role may read, no demo data.
Each record gets a short number (V1, A2, ...) which the answer must name as its source.
"""

import re
import uuid
from dataclasses import dataclass, field

from sqlalchemy import String, case, cast, or_
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext
from app.models.asset import Asset
from app.models.endpoint import Device
from app.models.incident import Incident
from app.models.organization import OrganizationMember
from app.models.siem import SiemAlert
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.services import security_metrics as metrics
from app.services.assistant_context import figures, gather_user_security_context
from app.services.endpoint_service import device_status

MAX_CHARS = 6000  # all records together; the free plan of the provider allows about 8,000 tokens a minute
# page a source opens -> permission needed to see it
PAGES = {"vulnerabilities": P.VULNS_READ, "siem": P.SIEM_READ, "incidents": P.INCIDENTS_READ,
         "endpoints": P.ENDPOINTS_READ, "scanner": P.SCANS_READ, "threat-intel": P.INTEL_READ,
         "phishing": P.PHISHING_READ, "network": P.NETWORK_READ}
_COMMON = set("""about alert alerts could critical current device devices does explain finding findings from give have
how incident incidents latest list many most open please posture problem problems recommend remediation remediations
report review risk risks scan scans security severity should show site sites status summarize summary tell that their
there these this today vulnerabilities vulnerability week what when where which with would your""".split())


@dataclass
class Source:
    ref: str
    page: str
    id: uuid.UUID | None
    title: str
    facts: dict


@dataclass
class Material:
    sources: list[Source]
    users: set[str] = field(default_factory=set)
    devices: set[str] = field(default_factory=set)


def _terms(question: str) -> list[str]:
    words = [w.strip(".-:@_") for w in re.findall(r"[\w.@:-]{4,80}", question.lower())]
    return list(dict.fromkeys(w for w in words if len(w) >= 4 and w not in _COMMON))[:6]


def _matches(terms, *columns):
    def like(term):
        return "%" + re.sub(r"([\\%_])", r"\\\1", term) + "%"
    return or_(*(column.ilike(like(t), escape="\\") for t in terms for column in columns))


def _pick(query, model, order, terms, columns, earlier, limit):
    """What the question names, then what the last answer used, then the most important ones."""
    found = query["all"].filter(_matches(terms, *columns)).order_by(*order).limit(4).all() if terms else []
    ids = earlier.get(model.__tablename__, [])
    found += query["all"].filter(model.id.in_(ids)).order_by(*order).limit(4).all() if ids else []
    found += query["open"].order_by(*order).limit(limit).all()
    return list({row.id: row for row in found}.values())[:limit]


def _short(text: str, n: int = 220) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[:n] + "…"


def _day(value) -> str | None:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else None


def _rank(column):
    return case({level: i for i, level in enumerate(metrics.SEVERITIES)}, value=cast(column, String), else_=9)


TABLES = {"vulnerabilities": Vulnerability.__tablename__, "siem": SiemAlert.__tablename__,
          "incidents": Incident.__tablename__, "endpoints": Device.__tablename__}


def collect(db: Session, ctx: TenantContext, question: str, earlier_sources: list[dict]) -> Material:
    """`earlier_sources` come from the last stored answer; every one is looked up again with today's permissions."""
    org_id, terms = ctx.org_id, _terms(question)
    earlier: dict[str, list] = {}
    for s in earlier_sources:
        if s.get("id") and s.get("page") in TABLES:
            earlier.setdefault(TABLES[s["page"]], []).append(uuid.UUID(s["id"]))
    out = Material([])
    groups: list[list[Source]] = []

    def add(prefix, page, rows, facts):
        groups.append([Source(f"{prefix}{i}", page, row.id, title, {k: v for k, v in f.items() if v not in (None, "")})
                       for i, row in enumerate(rows, 1) for title, f in [facts(row)]])

    if ctx.has(P.VULNS_READ):
        rows = _pick({"all": metrics.vulnerabilities(db, org_id), "open": metrics.open_vulnerabilities(db, org_id)},
                     Vulnerability,
                     (Vulnerability.known_exploited.desc(), _rank(Vulnerability.severity), Vulnerability.first_seen_at),
                     terms, (Vulnerability.title, Vulnerability.cve_ids), earlier, 7)
        names = dict(db.query(Asset.id, Asset.name).filter(
            Asset.organization_id == org_id, Asset.id.in_({v.asset_id for v in rows if v.asset_id})))
        add("V", "vulnerabilities", rows, lambda v: (v.title, {
            "type": "vulnerability", "title": v.title, "severity": v.severity.value, "status": v.status.value,
            "asset": names.get(v.asset_id), "cve": v.cve_ids, "actively_exploited": v.known_exploited or None,
            "first_seen": _day(v.first_seen_at), "due": _day(v.due_at), "how_to_fix": _short(v.recommendation)}))
    if ctx.has(P.SIEM_READ):
        rows = _pick({"all": metrics.alerts(db, org_id), "open": metrics.open_alerts(db, org_id)}, SiemAlert,
                     (_rank(SiemAlert.severity), SiemAlert.created_at.desc()), terms,
                     (SiemAlert.title, SiemAlert.src_ip, SiemAlert.user_name, SiemAlert.host), earlier, 6)
        out.users.update(a.user_name for a in rows if a.user_name)
        out.devices.update(a.host for a in rows if a.host)
        add("A", "siem", rows, lambda a: (a.title, {
            "type": "SIEM alert", "title": a.title, "severity": a.severity, "status": a.status.value,
            "raised": _day(a.created_at), "events": a.event_count, "from_address": a.src_ip, "user": a.user_name,
            "device": a.host, "description": _short(a.description)}))
    if ctx.has(P.INCIDENTS_READ):
        rows = _pick({"all": metrics.incidents(db, org_id), "open": metrics.open_incidents(db, org_id)}, Incident,
                     (Incident.due_at.is_(None), Incident.due_at, Incident.created_at.desc()), terms,
                     (Incident.title,), earlier, 5)
        now = metrics._now()
        add("I", "incidents", rows, lambda i: (i.title, {
            "type": "incident", "title": i.title, "severity": i.severity.value, "status": i.status.value,
            "opened": _day(i.created_at), "due": _day(i.due_at),
            "overdue": (i.status not in metrics.FINISHED and i.due_at is not None
                        and _aware(i.due_at) < now) or None,
            "description": _short(i.description)}))
    if ctx.has(P.ENDPOINTS_READ):
        devices = db.query(Device).filter(Device.organization_id == org_id, Device.revoked_at.is_(None)).order_by(
            Device.last_seen_at, Device.id).limit(500).all()
        # Every device name, not only the chosen ones: alerts and incidents can mention any of them.
        out.devices.update(n for d in devices for n in (d.hostname, d.display_name) if n)
        ids = earlier.get(Device.__tablename__, [])

        def wanted(d):
            name = f"{d.hostname} {d.display_name}".lower()
            return any(t in name for t in terms) or d.id in ids
        rows = sorted((d for d in devices if wanted(d) or device_status(d) == "offline"), key=lambda d: not wanted(d))
        add("D", "endpoints", rows[:4], lambda d: (d.display_name or d.hostname, {
            "type": "device", "name": d.display_name or d.hostname, "status": device_status(d),
            "system": f"{d.os_name} {d.os_version}".strip() or d.platform, "last_seen": _day(d.last_seen_at)}))
    if ctx.has(P.SCANS_READ):
        rows = sorted(metrics.latest_scores(db, org_id).values(), key=lambda r: (r.security_score, r.target_url))[:4]
        add("S", "scanner", rows, lambda s: (f"Scan of {s.target_url}", {
            "type": "latest scan of a site", "site": s.target_url, "score_of_100": s.security_score}))
    groups.append([Source(f"F{i}", page, None, text, {"type": "figure", "text": text})
                   for i, (text, page) in enumerate(figures(gather_user_security_context(db, ctx)), 1)])

    for name, email in db.query(User.full_name, User.email).join(
            OrganizationMember, OrganizationMember.user_id == User.id).filter(
            OrganizationMember.organization_id == org_id).limit(500):
        out.users.update((name, email.split("@")[0]))

    # Figures first, then one record of each kind in turn, until the space is used up.
    order = groups.pop()
    for i in range(max((len(g) for g in groups), default=0)):
        order += [g[i] for g in groups if i < len(g)]
    size = 0
    for source in order:
        size += sum(len(k) + len(str(v)) + 6 for k, v in source.facts.items())
        if size > MAX_CHARS:
            break
        out.sources.append(source)
    return out


def _aware(value):
    from datetime import timezone

    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
