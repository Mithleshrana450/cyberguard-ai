"""
Security reports (Phase 5.5): one content for the screen, PDF, CSV and JSON, so they cannot disagree.

* Figures come from the shared definitions in security_metrics.
* A report only contains modules the person's role may read. What was left out is named, never shown as zero.
* A list that was cut says so (`total` and `shown`).
* Every report names the organization, the period, the filters, who created it and how it was counted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import case, or_
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext
from app.models.asset import Asset
from app.models.endpoint import Device
from app.models.incident import Incident, IncidentSeverity
from app.models.network import NetworkScan
from app.models.phishing import PhishingAnalysis
from app.models.scan import FindingSeverity, Scan
from app.models.siem import SiemAlert
from app.models.threat_intel import ThreatLookup
from app.models.user import User
from app.models.vulnerability import Vulnerability, VulnStatus
from app.services import security_metrics as metrics
from app.services.csv_export import dicts_to_csv
from app.services.endpoint_service import device_status
from app.services.siem_pipeline import OPEN_STATUSES

MAX_DAYS = 366
PERIODS = {"7d": 7, "30d": 30, "90d": 90}
PREVIEW_ROWS, PDF_ROWS, FILE_ROWS = 10, 300, 10_000
FIXED = (VulnStatus.FIXED, VulnStatus.VERIFIED)
LEVELS = ("critical", "high", "medium", "low")

# kind -> (title, what it is for, permission, can be filtered by severity and open/new)
KINDS = {
    "executive": ("Executive summary", "One overview for managers and customers", None, False),
    "vulnerabilities": ("Vulnerabilities", "Weaknesses, how to fix them, and accepted risks", P.VULNS_READ, True),
    "incidents": ("Incidents", "What happened, who handles it and what is overdue", P.INCIDENTS_READ, True),
    "alerts": ("SIEM alerts", "Alerts raised by your detection rules", P.SIEM_READ, True),
    "websites": ("Website scans", "Scores of your sites and the scans in the period", P.SCANS_READ, False),
    "devices": ("Devices", "Enrolled devices and which of them are offline", P.ENDPOINTS_READ, False),
    "threat-intel": ("Threat intelligence", "Lookups of addresses, domains and files", P.INTEL_READ, False),
    "phishing": ("Phishing checks", "Checked links and messages with their risk", P.PHISHING_READ, False),
    "network": ("Network scans", "Discovery scans and the hosts they found", P.NETWORK_READ, False),
}


@dataclass
class Period:
    start: datetime
    end: datetime  # not included

    @property
    def before(self) -> datetime:
        return self.start - (self.end - self.start)

    @property
    def last_day(self) -> date:
        return (self.end - timedelta(seconds=1)).date()


def _bad(text: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, text)


def period_of(name: str, first: date | None, last: date | None) -> Period:
    now = metrics._now()
    newest = now.replace(microsecond=0) + timedelta(seconds=1)
    if name != "custom":
        return Period(newest - timedelta(days=PERIODS[name]), newest)
    if first is None or last is None:
        raise _bad("Choose a first and a last day.")
    if last < first:
        raise _bad("The last day is before the first day.")
    if first > now.date() or first.year < 2000:
        raise _bad("The first day must be between 2000 and today.")
    if (last - first).days >= MAX_DAYS:
        raise _bad(f"A report covers at most {MAX_DAYS} days.")
    start = datetime.combine(first, time(), timezone.utc)
    return Period(start, min(datetime.combine(min(last, now.date()), time(), timezone.utc) + timedelta(days=1), newest))


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def _value(item) -> str:
    return getattr(item, "value", item)


def _words(item) -> str:
    return _value(item).replace("_", " ")


def _within(query, column, start: datetime, end: datetime):
    return query.filter(column >= start, column < end)


def _levels(query, column, kind, least: str | None):
    if least is None:
        return query
    return query.filter(column.in_([kind(level) for level in LEVELS[:LEVELS.index(least) + 1]]))


def _rank(column, kind):
    return case(*[(column == kind(level), n) for n, level in enumerate(LEVELS)], else_=len(LEVELS))


def _figure(label: str, value, before=None, unit: str = "") -> dict:
    return {"label": label, "value": value, "before": before, "unit": unit}


def _change(label: str, query, column, p: Period) -> dict:
    return _figure(label, _within(query, column, p.start, p.end).count(),
                   _within(query, column, p.before, p.start).count())


def _days(query, begin, finish, p: Period) -> float | None:
    """Average number of days from begin to finish, for what finished in the period."""
    spans = [(_utc(b) - _utc(a)).total_seconds() for a, b in
             _within(query, finish, p.start, p.end).with_entities(begin, finish)]
    return round(max(sum(spans) / len(spans), 0) / 86400, 1) if spans else None


def _section(title: str, page: str | None, columns: list[tuple[str, str, int]], total: int, rows: list[dict],
             note: str = "") -> dict:
    """columns: (key, heading, width in the PDF in mm; together 174)."""
    return {"title": title, "page": page, "note": note, "total": total, "shown": len(rows),
            "columns": [{"key": k, "label": label, "width": width} for k, label, width in columns], "rows": rows}


def _names(db: Session, ids) -> dict:
    ids = {i for i in ids if i}
    return {u.id: u.full_name for u in db.query(User).filter(User.id.in_(ids))} if ids else {}


# --------------------------------------------------------------------------
# lists
# --------------------------------------------------------------------------

def _vulnerability_list(db: Session, title: str, query, limit: int, note: str = "") -> dict:
    rows = query.outerjoin(Asset, Asset.id == Vulnerability.asset_id).order_by(
        Vulnerability.known_exploited.desc(), _rank(Vulnerability.severity, FindingSeverity),
        Vulnerability.first_seen_at, Vulnerability.id).with_entities(Vulnerability, Asset.name).limit(limit)
    return _section(title, "vulnerabilities", [
        ("severity", "Severity", 16), ("title", "Vulnerability", 44), ("asset", "Asset", 28), ("status", "Status", 18),
        ("found", "Found", 19), ("recommendation", "How to fix it", 49)], query.count(), [
        {"id": v.id, "severity": _value(v.severity), "title": v.title, "asset": asset or "",
         "status": _words(v.status), "found": _utc(v.first_seen_at), "recommendation": v.recommendation,
         "due": _utc(v.due_at), "fixed": _utc(v.resolved_at), "cve_ids": v.cve_ids,
         "known_exploited": v.known_exploited} for v, asset in rows], note)


def _incident_list(db: Session, title: str, query, limit: int) -> dict:
    found = query.order_by(_rank(Incident.severity, IncidentSeverity), Incident.created_at.desc(),
                           Incident.id).limit(limit).all()
    names, now = _names(db, [i.assigned_to for i in found]), metrics._now()
    return _section(title, "incidents", [
        ("severity", "Severity", 16), ("title", "Incident", 52), ("status", "Status", 22),
        ("assigned_to", "Assigned to", 30), ("reported", "Reported", 19), ("due", "Due", 19),
        ("overdue", "Overdue", 16)], query.count(), [
        {"id": i.id, "severity": _value(i.severity), "title": i.title, "status": _words(i.status),
         "assigned_to": names.get(i.assigned_to, ""), "reported": _utc(i.created_at), "due": _utc(i.due_at),
         "overdue": bool(i.due_at and _utc(i.due_at) < now and i.status not in metrics.FINISHED),
         "closed": _utc(i.closed_at), "root_cause": i.root_cause} for i in found])


def _alert_list(title: str, query, limit: int) -> dict:
    rows = query.order_by(_rank(SiemAlert.severity, str), SiemAlert.created_at.desc(), SiemAlert.id).limit(limit)
    return _section(title, "siem", [
        ("severity", "Severity", 16), ("title", "Alert", 52), ("status", "Status", 20), ("events", "Events", 13),
        ("from_address", "From address", 27), ("user", "User", 27), ("raised", "Raised", 19)], query.count(), [
        {"id": a.id, "severity": a.severity, "title": a.title, "status": _words(a.status), "events": a.event_count,
         "from_address": a.src_ip or "", "user": a.user_name or "", "device": a.host or "",
         "raised": _utc(a.created_at), "resolved": _utc(a.resolved_at)} for a in rows])


def _site_list(db: Session, org_id, p: Period, limit: int) -> dict:
    latest = sorted(metrics.latest_scores(db, org_id, before=p.end).values(),
                    key=lambda r: (r.security_score, r.target_url))
    return _section("Score of each site", "scanner", [("site", "Site", 144), ("score", "Score of 100", 30)],
                    len(latest), [{"id": r.id, "site": r.target_url, "score": r.security_score}
                                  for r in latest[:limit]], "Latest scan of each active site, lowest score first.")


def _plain_list(title: str, page: str, query, model, limit: int, columns, make) -> dict:
    rows = query.order_by(model.created_at.desc(), model.id).limit(limit)
    return _section(title, page, columns, query.count(), [{"id": r.id, **make(r)} for r in rows])


# --------------------------------------------------------------------------
# one builder per report: returns (figures, sections)
# --------------------------------------------------------------------------

def _scope(show: str, open_query, all_query, column, p: Period):
    return ("open now", open_query) if show == "open" else ("new in the period", _within(all_query, column, p.start, p.end))


def _vulnerabilities(db, ctx, p, least, show, limit):
    org, now = ctx.org_id, metrics._now()

    def only(query):
        return _levels(query, Vulnerability.severity, FindingSeverity, least)
    everything, opened = only(metrics.vulnerabilities(db, org)), only(metrics.open_vulnerabilities(db, org))
    fixed = everything.filter(Vulnerability.status.in_(FIXED))
    accepted = everything.filter(Vulnerability.status == VulnStatus.ACCEPTED_RISK)
    name, listed = _scope(show, opened, everything, Vulnerability.first_seen_at, p)
    figures = [_figure("Open now", opened.count()),
               _figure("Actively exploited, open now", opened.filter(Vulnerability.known_exploited.is_(True)).count()),
               _figure("Overdue now", opened.filter(Vulnerability.due_at < now).count()),
               _change("New", everything, Vulnerability.first_seen_at, p),
               _change("Fixed", fixed, Vulnerability.resolved_at, p),
               _figure("Average time to fix", _days(fixed, Vulnerability.first_seen_at, Vulnerability.resolved_at, p),
                       unit="days")]
    risks = accepted.order_by(_rank(Vulnerability.severity, FindingSeverity), Vulnerability.id).limit(limit)
    return figures, [
        _vulnerability_list(db, f"Vulnerabilities {name}", listed, limit),
        _section("Accepted risks", "vulnerabilities", [
            ("severity", "Severity", 16), ("title", "Vulnerability", 60), ("reason", "Reason", 78),
            ("until", "Accepted until", 20)], accepted.count(), [
            {"id": v.id, "severity": _value(v.severity), "title": v.title, "reason": v.status_reason,
             "until": _utc(v.accepted_until)} for v in risks], "Known weaknesses that someone decided to accept."),
    ]


def _incidents(db, ctx, p, least, show, limit):
    org, now = ctx.org_id, metrics._now()

    def only(query):
        return _levels(query, Incident.severity, IncidentSeverity, least)
    everything, opened = only(metrics.incidents(db, org)), only(metrics.open_incidents(db, org))
    name, listed = _scope(show, opened, everything, Incident.created_at, p)
    return [_figure("Open now", opened.count()), _figure("Overdue now", opened.filter(Incident.due_at < now).count()),
            _change("New", everything, Incident.created_at, p), _change("Closed", everything, Incident.closed_at, p),
            _figure("Average time to close", _days(everything, Incident.created_at, Incident.closed_at, p),
                    unit="days")], [_incident_list(db, f"Incidents {name}", listed, limit)]


def _alerts(db, ctx, p, least, show, limit):
    def only(query):
        return _levels(query, SiemAlert.severity, str, least)
    everything, opened = only(metrics.alerts(db, ctx.org_id)), only(metrics.open_alerts(db, ctx.org_id))
    name, listed = _scope(show, opened, everything, SiemAlert.created_at, p)
    return [_figure("Open now", opened.count()), _change("New", everything, SiemAlert.created_at, p),
            _change("Handled", everything.filter(SiemAlert.status.not_in(OPEN_STATUSES)), SiemAlert.resolved_at, p)], [
        _alert_list(f"Alerts {name}", listed, limit)]


def _score(db, org_id, p: Period) -> dict:
    def at(moment):
        return metrics.average(r.security_score for r in metrics.latest_scores(db, org_id, before=moment).values())
    return _figure("Site score at the end of the period", at(p.end), at(p.start), "of 100")


def _websites(db, ctx, p, least, show, limit):
    org = ctx.org_id
    query = _within(db.query(Scan).filter(Scan.organization_id == org), Scan.started_at, p.start, p.end)
    rows = query.order_by(Scan.started_at.desc(), Scan.id).limit(limit)
    sites = _site_list(db, org, p, limit)
    return [_score(db, org, p), _figure("Sites with a score", sites["total"]),
            _change("Scans completed", metrics.completed_scans(db, org), metrics.SCANNED, p)], [
        _section("Scans in the period", "scanner", [("site", "Site", 104), ("status", "Status", 25),
                                                    ("score", "Score", 20), ("started", "Started", 25)],
                 query.count(), [{"id": s.id, "site": s.target_url, "status": _words(s.status),
                                  "score": s.security_score, "started": _utc(s.started_at)} for s in rows]), sites]


def _devices(db, ctx, p, least, show, limit):
    now = metrics._now()
    found = [(device_status(d, now), d) for d in db.query(Device).filter(
        Device.organization_id == ctx.org_id, Device.revoked_at.is_(None)).order_by(Device.hostname, Device.id)]
    found.sort(key=lambda pair: pair[0] != "offline")
    return [_figure("Devices now", len(found)), _figure("Offline devices now", sum(s == "offline" for s, _ in found))], [
        _section("Devices", "endpoints", [
            ("device", "Device", 50), ("status", "Status", 18), ("system", "System", 48), ("agent", "Agent", 20),
            ("last_seen", "Last seen", 38)], len(found), [
            {"id": d.id, "device": d.display_name or d.hostname, "status": state,
             "system": f"{d.os_name} {d.os_version}".strip() or d.platform, "agent": d.agent_version,
             "last_seen": _utc(d.last_seen_at)} for state, d in found[:limit]],
            "The state when the report was created. The period does not change this list.")]


def _threat_intel(db, ctx, p, least, show, limit):
    base = db.query(ThreatLookup).filter(ThreatLookup.organization_id == ctx.org_id)
    return [_change("Lookups", base, ThreatLookup.created_at, p)], [_plain_list(
        "Lookups in the period", "threat-intel", _within(base, ThreatLookup.created_at, p.start, p.end), ThreatLookup,
        limit, [("type", "Type", 24), ("value", "Looked up", 95), ("verdict", "Result", 25), ("time", "Time", 30)],
        lambda t: {"type": _words(t.lookup_type), "value": t.query_value, "verdict": _words(t.verdict),
                   "time": _utc(t.created_at)})]


def _phishing(db, ctx, p, least, show, limit):
    base = db.query(PhishingAnalysis).filter(PhishingAnalysis.organization_id == ctx.org_id)
    return [_change("Checks", base, PhishingAnalysis.created_at, p)], [_plain_list(
        "Checks in the period", "phishing", _within(base, PhishingAnalysis.created_at, p.start, p.end),
        PhishingAnalysis, limit, [("type", "Type", 20), ("checked", "Checked", 84), ("risk", "Risk", 20),
                                  ("score", "Risk score", 20), ("time", "Time", 30)],
        lambda a: {"type": _words(a.analysis_type), "checked": a.input_preview, "risk": _words(a.risk_level),
                   "score": a.risk_score, "time": _utc(a.created_at)})]


def _network(db, ctx, p, least, show, limit):
    base = db.query(NetworkScan).filter(NetworkScan.organization_id == ctx.org_id)
    return [_change("Network scans", base, NetworkScan.created_at, p)], [_plain_list(
        "Network scans in the period", "network", _within(base, NetworkScan.created_at, p.start, p.end), NetworkScan,
        limit, [("range", "Range", 64), ("status", "Status", 30), ("checked", "Hosts checked", 25),
                ("found", "Hosts found", 25), ("time", "Time", 30)],
        lambda n: {"range": n.target_range, "status": _words(n.status), "checked": n.hosts_scanned,
                   "found": n.hosts_up, "time": _utc(n.created_at)})]


def _executive(db, ctx, p, least, show, limit):
    org, now, limit = ctx.org_id, metrics._now(), min(limit, 10)
    figures, sections = [], []
    if ctx.has(P.SCANS_READ):
        figures.append(_score(db, org, p))
    if ctx.has(P.VULNS_READ):
        everything, opened = metrics.vulnerabilities(db, org), metrics.open_vulnerabilities(db, org)
        urgent = opened.filter(or_(Vulnerability.severity == FindingSeverity.CRITICAL,
                                   Vulnerability.known_exploited.is_(True)))
        figures += [_figure("Open vulnerabilities now", opened.count()),
                    _figure("Critical or actively exploited, open now", urgent.count()),
                    _change("New vulnerabilities", everything, Vulnerability.first_seen_at, p),
                    _change("Vulnerabilities fixed", everything.filter(Vulnerability.status.in_(FIXED)),
                            Vulnerability.resolved_at, p)]
        sections.append(_vulnerability_list(db, "What to fix first", opened, limit))
    if ctx.has(P.INCIDENTS_READ):
        everything, opened = metrics.incidents(db, org), metrics.open_incidents(db, org)
        figures += [_figure("Open incidents now", opened.count()),
                    _figure("Overdue incidents now", opened.filter(Incident.due_at < now).count()),
                    _change("New incidents", everything, Incident.created_at, p),
                    _change("Incidents closed", everything, Incident.closed_at, p)]
        sections.append(_incident_list(db, "Open incidents", opened, limit))
    if ctx.has(P.SIEM_READ):
        everything, opened = metrics.alerts(db, org), metrics.open_alerts(db, org)
        figures += [_figure("Open SIEM alerts now", opened.count()),
                    _change("New SIEM alerts", everything, SiemAlert.created_at, p)]
        sections.append(_alert_list("Open critical and high alerts",
                                    opened.filter(SiemAlert.severity.in_(("critical", "high"))), limit))
    if ctx.has(P.SCANS_READ):
        sections.append(_site_list(db, org, p, limit))
    if ctx.has(P.ENDPOINTS_READ):
        figures += _devices(db, ctx, p, None, show, 0)[0]
    return figures, sections


_BUILDERS = {"executive": _executive, "vulnerabilities": _vulnerabilities, "incidents": _incidents, "alerts": _alerts,
             "websites": _websites, "devices": _devices, "threat-intel": _threat_intel, "phishing": _phishing,
             "network": _network}


# --------------------------------------------------------------------------
# the report
# --------------------------------------------------------------------------

def kinds_for(ctx: TenantContext) -> list[dict]:
    return [{"kind": k, "title": title, "about": about, "filters": filters}
            for k, (title, about, needed, filters) in KINDS.items() if needed is None or ctx.has(needed)]


def _sentences(figures: list[dict]) -> list[str]:
    """The figures in words, for readers who only read the first lines. Written by rules, not by AI."""
    value = {f["label"]: f for f in figures}
    out = []

    def count(n, one, many):
        return f"1 {one}" if n == 1 else f"{n} {many}"
    if f := value.get("Site score at the end of the period"):
        if f["value"] is None:
            out.append("No website was scanned yet, so there is no site score.")
        else:
            text = f"Your sites score {f['value']} out of 100"
            if f["before"] is not None and f["before"] != f["value"]:
                text += f", {'up' if f['value'] > f['before'] else 'down'} from {f['before']}"
            out.append(text + ".")
    if f := value.get("Critical or actively exploited, open now"):
        out.append(f"{count(f['value'], 'vulnerability is', 'vulnerabilities are')} critical or already used in "
                   "attacks elsewhere. Fix these first." if f["value"] else
                   "No open vulnerability is critical or known to be used in attacks.")
    if f := value.get("Open incidents now"):
        late = value["Overdue incidents now"]["value"]
        out.append(f"{count(f['value'], 'incident is', 'incidents are')} open" +
                   (f", {late} overdue." if late else "." if not f["value"] else ", none overdue."))
    if (f := value.get("Offline devices now")) and f["value"]:
        out.append(f"{count(f['value'], 'device is', 'devices are')} offline and not being monitored.")
    return out


def build(db: Session, ctx: TenantContext, kind: str, p: Period, least: str | None, show: str, limit: int) -> dict:
    title, _, needed, filters = KINDS[kind]
    if needed is not None and not ctx.has(needed):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role cannot read this module.")
    if not filters:
        least = None
    now = metrics._now()
    figures, sections = _BUILDERS[kind](db, ctx, p, least, show, limit)
    chosen = [{"label": "Severity", "value": f"{least} and above" if least and least != "critical" else least or "all"},
              {"label": "List", "value": "open now" if show == "open" else "new in the period"}] if filters else []
    how = [f"The period runs from {p.start:%Y-%m-%d %H:%M} to {p.end:%Y-%m-%d %H:%M} UTC. \"Before\" is the period of "
           "the same length directly before it.",
           "Figures with \"now\" show the state when the report was created, not at the end of the period."]
    if kind in ("executive", "vulnerabilities"):
        how.append("A vulnerability counts once, however many scans found it.")
    if kind in ("executive", "websites"):
        how.append("The site score is the average of the latest scan of each active site.")
    if kind in ("executive", "alerts"):
        how.append("Demo alerts are not counted.")
    how.append("The report covers what CyberGuard AI recorded. It is not a penetration test, a certificate or proof "
               "that nothing else is wrong.")
    missing = [other for k, (other, _, perm, _) in KINDS.items() if perm and not ctx.has(perm)
               and k in ("vulnerabilities", "incidents", "alerts", "websites", "devices")] if kind == "executive" else []
    slug = re.sub(r"[^a-z0-9-]+", "-", ctx.organization.slug.lower())[:40].strip("-") or "organization"
    return {"kind": kind, "title": title, "organization": ctx.organization.name, "created_at": now,
            "created_by": ctx.user.full_name, "start": p.start, "end": p.end, "filters": chosen,
            "summary": _sentences(figures) if kind == "executive" else [], "figures": figures, "sections": sections,
            "not_included": missing, "how": how,
            "filename": f"cyberguard-{slug}-{kind}-{p.start:%Y%m%d}-{p.last_day:%Y%m%d}"}


def csv_text(report: dict) -> str:
    """An empty list still gets its headings, so the file does not look broken."""
    return dicts_to_csv(csv_rows(report)) or ",".join(c["key"] for c in report["sections"][0]["columns"]) + "\r\n"


def csv_rows(report: dict) -> list[dict]:
    """The main list with every field; the executive summary has no single list, so its figures."""
    if report["kind"] == "executive":
        return [{"figure": f["label"], "value": "" if f["value"] is None else f["value"],
                 "before": "" if f["before"] is None else f["before"], "unit": f["unit"]} for f in report["figures"]]
    return [{k: v.isoformat() if isinstance(v, datetime) else "" if v is None else str(v) if k == "id" else v
             for k, v in row.items()} for row in report["sections"][0]["rows"]]
