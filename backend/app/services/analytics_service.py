"""
Analytics service - organization-wide executive view.

Everything is filtered by the caller's organization_id: an analyst sees how
THEIR organization is doing, never another tenant's numbers. Access is gated
by the `analytics:read` permission in the API layer.
"""

from sqlalchemy.orm import Session

from app.models.incident import Incident, IncidentStatus
from app.models.organization import MemberStatus, OrganizationMember
from app.models.phishing import PhishingAnalysis
from app.models.scan import Scan, ScanFinding, ScanStatus
from app.models.security_event import SecurityAlert
from app.services.analytics_data import bucket_by_day, compute_distribution, compute_score_distribution


def gather_analytics(db: Session, org_id, days: int = 30) -> dict:
    alerts = db.query(SecurityAlert.created_at, SecurityAlert.severity).filter(SecurityAlert.organization_id == org_id).all()
    alert_timestamps = [a.created_at.isoformat() for a in alerts]
    alert_severities = [a.severity.value for a in alerts]

    incidents = db.query(Incident).filter(Incident.organization_id == org_id).all()
    incident_timestamps = [i.created_at.isoformat() for i in incidents]

    completed_scans = (
        db.query(Scan).filter(Scan.organization_id == org_id, Scan.status == ScanStatus.COMPLETED).all()
    )
    scores = [s.security_score for s in completed_scans if s.security_score is not None]

    finding_severities = [
        f.severity.value
        for f in db.query(ScanFinding.severity)
        .join(Scan, ScanFinding.scan_id == Scan.id)
        .filter(Scan.organization_id == org_id)
        .all()
    ]
    phishing_levels = [
        p.risk_level.value
        for p in db.query(PhishingAnalysis.risk_level).filter(PhishingAnalysis.organization_id == org_id).all()
    ]

    total_incidents = len(incidents)
    resolved_or_closed = len(
        [i for i in incidents if i.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)]
    )
    resolution_rate = round((resolved_or_closed / total_incidents) * 100) if total_incidents else None

    total_members = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.organization_id == org_id, OrganizationMember.status == MemberStatus.ACTIVE)
        .count()
    )
    avg_score = round(sum(scores) / len(scores)) if scores else None

    return {
        "alert_trend": bucket_by_day(alert_timestamps, days),
        "incident_trend": bucket_by_day(incident_timestamps, days),
        "scan_score_distribution": compute_score_distribution(scores),
        "finding_severity_distribution": compute_distribution(finding_severities),
        "alert_severity_distribution": compute_distribution(alert_severities),
        "phishing_risk_distribution": compute_distribution(phishing_levels),
        "executive_summary": {
            "total_users": total_members,
            "total_scans": len(completed_scans),
            "average_security_score": avg_score,
            "total_alerts": len(alert_timestamps),
            "total_incidents": total_incidents,
            "incident_resolution_rate_percent": resolution_rate,
        },
    }
