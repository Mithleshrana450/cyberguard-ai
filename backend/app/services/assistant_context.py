"""
Security context gathering for the AI assistant.

Split into two pieces, same principle as every other module's pure/impure
separation:
  - build_context_summary(): takes a plain dict of already-fetched numbers
    and formats it into a text block for the LLM prompt. No DB access -
    fully unit testable with synthetic data.
  - gather_user_security_context(): the impure part, runs the actual
    queries across several modules' tables. Not unit tested
    directly (it's mostly "does SQLAlchemy work"), but its OUTPUT shape
    is what feeds the tested pure function.
"""

from sqlalchemy.orm import Session

from app.models.network import NetworkScan
from app.models.phishing import PhishingAnalysis, RiskLevel
from app.models.threat_intel import ThreatLookup, Verdict
from app.models.vulnerability import Vulnerability
from app.services import security_metrics as metrics


def build_context_summary(context: dict) -> str:
    org = context.get("organization")
    lines = [
        f"Current security context for the user's organization{f' ({org})' if org else ''} "
        "(use this to ground your answers):"
    ]

    if context.get("score") is not None:
        lines.append(f"- Website security score: {context['score']}/100, the average of the latest scan of "
                     f"{context['scanned_sites']} site(s). Lowest: {context['lowest_site']} with "
                     f"{context['lowest_score']}/100")
    elif "score" in context:
        lines.append("- No website scans have been run yet.")

    # Only what the person's role may read. A missing figure must not look like a zero.
    for key, label in (("critical_vulnerabilities", "Open critical vulnerabilities"),
                       ("open_vulnerabilities", "Open vulnerabilities of any severity"),
                       ("open_siem_alerts", "Open SIEM alerts"),
                       ("open_incidents", "Open incidents"),
                       ("malicious_threat_lookups", "Threat-intel lookups flagged malicious"),
                       ("risky_phishing_checks", "Phishing checks flagged high/critical risk")):
        if key in context:
            lines.append(f"- {label}: {context[key]}")

    if context.get("last_network_scan_hosts_up") is not None:
        lines.append(
            f"- Most recent network scan found {context['last_network_scan_hosts_up']} host(s) up "
            f"in range {context.get('last_network_scan_range', 'unknown')}"
        )

    return "\n".join(lines)


def gather_user_security_context(db: Session, ctx) -> dict:
    """Organization-scoped context for the AI assistant. Each section is only
    included if the caller's role may read that module, so the assistant can
    never reveal data the user could not open directly."""
    from app.core import permissions as P

    org_id = ctx.org_id
    context: dict = {"organization": ctx.organization.name}

    if ctx.has(P.SCANS_READ):
        score = metrics.score(db, org_id)
        context["score"] = score["value"]
        if score["lowest"]:
            context.update(scanned_sites=score["sites"], lowest_site=score["lowest"]["target_url"],
                           lowest_score=score["lowest"]["score"])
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
            context["last_network_scan_range"] = latest_net_scan.target_range

    return context
