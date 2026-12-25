"""
Analytics: what happened in the chosen number of days, organization-wide.

Counts come from security_metrics. A section is None when the caller's role may not read that module.
"""

from datetime import datetime, time, timedelta, timezone

from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext
from app.models.incident import Incident
from app.models.organization import MemberStatus, OrganizationMember
from app.models.phishing import PhishingAnalysis
from app.models.siem import SiemAlert
from app.models.vulnerability import Vulnerability
from app.services import security_metrics as metrics
from app.services.analytics_data import bucket_by_day, compute_distribution, compute_score_distribution
from app.services.incident_service import FINISHED


def gather_analytics(db: Session, ctx: TenantContext, days: int = 30) -> dict:
    org_id = ctx.org_id
    # The same whole UTC days as the charts, so the totals match them.
    first_day = datetime.now(timezone.utc).date() - timedelta(days=days - 1)
    since = datetime.combine(first_day, time.min, tzinfo=timezone.utc)

    alerts = incidents = phishing = findings = scores = scans = None
    if ctx.has(P.SIEM_READ):
        alerts = metrics.alerts(db, org_id).filter(SiemAlert.created_at >= since).with_entities(
            SiemAlert.created_at, SiemAlert.severity).all()
    if ctx.has(P.INCIDENTS_READ):
        incidents = metrics.incidents(db, org_id).filter(Incident.created_at >= since).with_entities(
            Incident.created_at, Incident.status).all()
    if ctx.has(P.PHISHING_READ):
        phishing = [level.value for (level,) in db.query(PhishingAnalysis.risk_level).filter(
            PhishingAnalysis.organization_id == org_id, PhishingAnalysis.created_at >= since)]
    if ctx.has(P.VULNS_READ):
        findings = {k: n for k, n in metrics.by_severity(
            metrics.open_vulnerabilities(db, org_id), Vulnerability.severity).items() if n}
    if ctx.has(P.SCANS_READ):
        scores = [r.security_score for r in metrics.latest_scores(db, org_id).values()]
        scans = metrics.completed_scans(db, org_id).filter(metrics.SCANNED >= since).count()

    finished = sum(1 for i in incidents or [] if i.status in FINISHED)
    return {
        "alert_trend": None if alerts is None else bucket_by_day([_iso(a.created_at) for a in alerts], days),
        "incident_trend": None if incidents is None else bucket_by_day([_iso(i.created_at) for i in incidents], days),
        "scan_score_distribution": None if scores is None else compute_score_distribution(scores),
        "finding_severity_distribution": findings,
        "alert_severity_distribution": None if alerts is None else _in_order([a.severity for a in alerts]),
        "phishing_risk_distribution": None if phishing is None else _in_order(phishing),
        "executive_summary": {
            "total_users": db.query(OrganizationMember).filter(
                OrganizationMember.organization_id == org_id,
                OrganizationMember.status == MemberStatus.ACTIVE).count(),
            "total_scans": scans,
            "average_security_score": metrics.average(scores or []),
            "total_alerts": None if alerts is None else len(alerts),
            "total_incidents": None if incidents is None else len(incidents),
            "incident_resolution_rate_percent": round(finished / len(incidents) * 100) if incidents else None,
        },
    }


def _in_order(levels: list[str]) -> dict:
    found = compute_distribution(levels)
    return {level: found[level] for level in metrics.SEVERITIES if level in found}


def _iso(value: datetime) -> str:
    return (value if value.tzinfo is None else value.astimezone(timezone.utc)).isoformat()
