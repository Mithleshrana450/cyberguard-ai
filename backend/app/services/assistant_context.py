"""
The organization's main figures for the AI assistant.

- gather_user_security_context(): reads them, only from modules the person's role may open.
- figures(): turns them into sentences, each with the page it belongs to. A missing figure is left out, so it can
  never look like a zero.
"""

from sqlalchemy.orm import Session

from app.models.network import NetworkScan
from app.models.phishing import PhishingAnalysis, RiskLevel
from app.models.threat_intel import ThreatLookup, Verdict
from app.models.vulnerability import Vulnerability
from app.services import security_metrics as metrics


def figures(context: dict) -> list[tuple[str, str]]:
    out = []
    if context.get("score") is not None:
        out.append((f"Website security score: {context['score']}/100, the average of the latest scan of "
                    f"{context['scanned_sites']} site(s)", "scanner"))
    elif "score" in context:
        out.append(("No website scans have been run yet", "scanner"))
    for key, label, page in (
            ("critical_vulnerabilities", "Open critical vulnerabilities", "vulnerabilities"),
            ("open_vulnerabilities", "Open vulnerabilities of any severity", "vulnerabilities"),
            ("open_siem_alerts", "Open SIEM alerts", "siem"),
            ("open_incidents", "Open incidents", "incidents"),
            ("malicious_threat_lookups", "Threat-intel lookups flagged malicious", "threat-intel"),
            ("risky_phishing_checks", "Phishing checks flagged high/critical risk", "phishing"),
            ("last_network_scan_hosts_up", "Devices found by the latest network scan", "network")):
        if key in context:
            out.append((f"{label}: {context[key]}", page))
    return out


def gather_user_security_context(db: Session, ctx) -> dict:
    """Organization-scoped context for the AI assistant. Each section is only
    included if the caller's role may read that module, so the assistant can
    never reveal data the user could not open directly."""
    from app.core import permissions as P

    org_id = ctx.org_id
    context: dict = {}

    if ctx.has(P.SCANS_READ):
        score = metrics.score(db, org_id)
        context["score"] = score["value"]
        if score["lowest"]:
            context["scanned_sites"] = score["sites"]
    if ctx.has(P.VULNS_READ):
        by_severity = metrics.by_severity(metrics.open_vulnerabilities(db, org_id), Vulnerability.severity)
        context["critical_vulnerabilities"] = by_severity["critical"]
        context["open_vulnerabilities"] = sum(by_severity.values())
    if ctx.has(P.SIEM_READ):
        context["open_siem_alerts"] = metrics.open_alerts(db, org_id).count()
    if ctx.has(P.INCIDENTS_READ):
        context["open_incidents"] = metrics.open_incidents(db, org_id).count()

    if ctx.has(P.INTEL_READ):
        context["malicious_threat_lookups"] = (
            db.query(ThreatLookup)
            .filter(ThreatLookup.organization_id == org_id, ThreatLookup.verdict == Verdict.MALICIOUS)
            .count()
        )

    if ctx.has(P.PHISHING_READ):
        context["risky_phishing_checks"] = (
            db.query(PhishingAnalysis)
            .filter(
                PhishingAnalysis.organization_id == org_id,
                PhishingAnalysis.risk_level.in_([RiskLevel.HIGH, RiskLevel.CRITICAL]),
            )
            .count()
        )

    if ctx.has(P.NETWORK_READ):
        latest_net_scan = (
            db.query(NetworkScan)
            .filter(NetworkScan.organization_id == org_id)
            .order_by(NetworkScan.created_at.desc())
            .first()
        )
        if latest_net_scan:
            context["last_network_scan_hosts_up"] = latest_net_scan.hosts_up

    return context
