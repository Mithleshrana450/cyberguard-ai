"""
Report data assembly.

Every function here returns a list of plain dicts (or a summary dict) -
that shape is deliberately generic because it feeds THREE different
consumers: the JSON preview endpoint, the CSV export (csv_export.py), and
the PDF report (pdf_report.py). Producing one normalized shape once,
rather than three module-specific formats, is what keeps those three
consumers simple.
"""

from sqlalchemy.orm import Session

from app.core import permissions as P

from app.models.incident import Incident
from app.models.network import NetworkScan
from app.models.phishing import PhishingAnalysis
from app.models.scan import Scan
from app.models.siem import SiemAlert
from app.models.threat_intel import ThreatLookup
from app.services import security_metrics as metrics
from app.services.siem_pipeline import OPEN_STATUSES

REPORT_TYPES = ("scans", "alerts", "threat-intel", "phishing", "network", "incidents")


def get_scans(db: Session, org_id, limit: int = 100) -> list[dict]:
    scans = (
        db.query(Scan).filter(Scan.organization_id == org_id).order_by(Scan.started_at.desc()).limit(limit).all()
    )
    return [
        {
            "id": str(s.id),
            "target_url": s.target_url,
            "status": s.status.value,
            "security_score": s.security_score,
            "started_at": s.started_at.isoformat(),
        }
        for s in scans
    ]


def get_alerts(db: Session, org_id, limit: int = 100) -> list[dict]:
    alerts = metrics.alerts(db, org_id).order_by(SiemAlert.created_at.desc()).limit(limit).all()
    return [
        {
            "id": str(a.id),
            "title": a.title,
            "severity": a.severity,
            "source_ip": a.src_ip or "",
            "is_resolved": a.status not in OPEN_STATUSES,
            "created_at": a.created_at.isoformat(),
        }
        for a in alerts
    ]


def get_threat_lookups(db: Session, org_id, limit: int = 100) -> list[dict]:
    lookups = (
        db.query(ThreatLookup)
        .filter(ThreatLookup.organization_id == org_id)
        .order_by(ThreatLookup.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": str(t.id),
            "lookup_type": t.lookup_type.value,
            "query_value": t.query_value,
            "verdict": t.verdict.value,
            "created_at": t.created_at.isoformat(),
        }
        for t in lookups
    ]


def get_phishing_analyses(db: Session, org_id, limit: int = 100) -> list[dict]:
    analyses = (
        db.query(PhishingAnalysis)
        .filter(PhishingAnalysis.organization_id == org_id)
        .order_by(PhishingAnalysis.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": str(p.id),
            "analysis_type": p.analysis_type.value,
            "input_preview": p.input_preview,
            "risk_score": p.risk_score,
            "risk_level": p.risk_level.value,
            "created_at": p.created_at.isoformat(),
        }
        for p in analyses
    ]


def get_network_scans(db: Session, org_id, limit: int = 100) -> list[dict]:
    scans = (
        db.query(NetworkScan)
        .filter(NetworkScan.organization_id == org_id)
        .order_by(NetworkScan.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": str(n.id),
            "target_range": n.target_range,
            "hosts_scanned": n.hosts_scanned,
            "hosts_up": n.hosts_up,
            "created_at": n.created_at.isoformat(),
        }
        for n in scans
    ]


def get_incidents(db: Session, org_id, limit: int = 100) -> list[dict]:
    query = db.query(Incident).filter(Incident.organization_id == org_id)
    incidents = query.order_by(Incident.created_at.desc()).limit(limit).all()
    return [
        {
            "id": str(i.id),
            "title": i.title,
            "status": i.status.value,
            "severity": i.severity.value,
            "created_at": i.created_at.isoformat(),
        }
        for i in incidents
    ]


# report section -> (permission required to include it, loader)
_SECTIONS = {
    "scans": (P.SCANS_READ, get_scans),
    "alerts": (P.SIEM_READ, get_alerts),
    "threat-intel": (P.INTEL_READ, get_threat_lookups),
    "phishing": (P.PHISHING_READ, get_phishing_analyses),
    "network": (P.NETWORK_READ, get_network_scans),
    "incidents": (P.INCIDENTS_READ, get_incidents),
}


def _section(db: Session, ctx, report_type: str) -> list[dict]:
    perm, loader = _SECTIONS[report_type]
    # A report never contains a module the caller's role cannot read
    # (e.g. viewers do not get SIEM alerts through an export).
    return loader(db, ctx.org_id) if ctx.has(perm) else []


def get_report_rows(db: Session, ctx, report_type: str) -> list[dict]:
    if report_type not in _SECTIONS:
        raise ValueError(f"Unknown report type: {report_type}")
    return _section(db, ctx, report_type)


def get_summary(db: Session, ctx) -> dict:
    all_scans = _section(db, ctx, "scans")
    all_alerts = _section(db, ctx, "alerts")
    all_incidents = _section(db, ctx, "incidents")

    def total(permission: str, query) -> int | None:
        # The lists above stop at 100 rows; the totals must not. None: the role may not see this.
        return query.count() if ctx.has(permission) else None

    org_id = ctx.org_id
    return {
        "organization": ctx.organization.name,
        "average_security_score": metrics.score(db, org_id)["value"] if ctx.has(P.SCANS_READ) else None,
        "total_scans": total(P.SCANS_READ, db.query(Scan).filter(Scan.organization_id == org_id)),
        "total_alerts": total(P.SIEM_READ, metrics.alerts(db, org_id)),
        "unresolved_alerts": total(P.SIEM_READ, metrics.open_alerts(db, org_id)),
        "total_incidents": total(P.INCIDENTS_READ, metrics.incidents(db, org_id)),
        "open_incidents": total(P.INCIDENTS_READ, metrics.open_incidents(db, org_id)),
        "recent_scans": all_scans[:5],
        "recent_alerts": all_alerts[:5],
        "recent_incidents": all_incidents[:5],
    }
