"""Runs a phishing analysis and stores its result (not the message itself)."""

import hashlib
import json

from sqlalchemy.orm import Session

from fastapi import HTTPException

from app.core.tenancy import TenantContext
from app.models.asset import HOST_TYPES, Asset, VerificationStatus
from app.models.phishing import AnalysisType, PhishingAnalysis
from app.models.threat_intel import LookupType, Verdict
from app.services import email_analysis, ioc_service, link_resolver
from app.services import phishing_analysis as pa
from app.services.audit_log import record_audit_log
from app.services.lookalike import is_ip, normalize_host, registrable_domain
from app.services import ai_usage
from app.services.ai_privacy import Hider
from app.services.phishing_ai import generate_explanation
from app.services.threat_intel_analysis import InvalidIndicatorError

SHOWN_URL = 500


def _findings_to_summary(findings: list[pa.Finding]) -> str:
    if not findings:
        return "No suspicious indicators detected."
    return "\n".join(f"- [{f.severity.upper()}] {f.title}: {f.description}" for f in findings[:20])


def own_domains(db: Session, org_id) -> list[str]:
    """Hostnames whose ownership this organization has verified."""
    rows = db.query(Asset.hostname).filter(
        Asset.organization_id == org_id, Asset.asset_type.in_(HOST_TYPES), Asset.hostname.isnot(None),
        Asset.verification_status == VerificationStatus.VERIFIED,
    ).distinct().limit(200)
    return sorted({normalize_host(h) for (h,) in rows if h and not is_ip(h)})


def _match_indicators(db: Session, org_id, candidates: list[tuple[LookupType, str]]) -> tuple[list, list[pa.Finding]]:
    """Compare against the organization's own indicator store. No outside service is asked."""
    keys: dict[str, str] = {}
    for kind, value in candidates:
        try:
            _, clean = ioc_service.detect(value, kind.value)
        except (InvalidIndicatorError, ValueError):
            continue
        if kind == LookupType.DOMAIN:
            for key, matched in ioc_service.siem_candidates("domain", clean):
                keys[key] = matched
        else:
            keys[ioc_service.value_key(kind, clean)] = clean
    matches, findings = [], []
    for key, ioc in ioc_service.matching_iocs(db, org_id, list(keys)).items():
        malicious = ioc.verdict == Verdict.MALICIOUS
        matches.append({"type": ioc.ioc_type.value, "value": keys[key][:SHOWN_URL], "verdict": ioc.verdict.value})
        findings.append(pa.Finding(
            "critical" if malicious else "high",
            "Contains a known malicious indicator" if malicious else "Contains an indicator on your watchlist",
            f"The {ioc.ioc_type.value} '{keys[key][:200]}' is in your threat intelligence store "
            f"({ioc.verdict.value}).", "intel"))
    return matches, findings


def _follow(db: Session, ctx: TenantContext, urls: list[str], own: list[str]) -> tuple[dict, list[pa.Finding]]:
    if not urls:
        return {}, []
    hosts = sorted({pa.url_host(u) for u in urls[:link_resolver.MAX_LINKS]})
    record_audit_log(db, ctx.user_id, "phishing.links_followed", details=", ".join(hosts)[:1000],
                     organization_id=ctx.org_id)
    results = link_resolver.resolve_many(urls)
    findings: list[pa.Finding] = []
    for url, res in results.items():
        start, end = pa.url_host(url), pa.url_host(res["final_url"])
        if end and registrable_domain(start) != registrable_domain(end):
            findings.append(pa.Finding("low", "Link leads to a different site",
                                       f"The link starts at '{start}' and ends at '{end}'."))
            findings += pa.analyze_url(res["final_url"], own)
        if res["status"] == "blocked" and res["hops"]:
            findings.append(pa.Finding("high", "Link redirects to an address that is not public",
                                       f"After '{start}', the link points to a destination we do not connect to. "
                                       f"{res['error']}"))
        elif res["status"] == "bad_certificate":
            findings.append(pa.Finding("medium", "Site has an invalid certificate",
                                       f"The certificate of '{end}' could not be trusted: {res['error']}."))
    return results, findings


def _shorten(result: dict | None) -> dict | None:
    if result is None:
        return None
    return {**result, "final_url": result["final_url"][:SHOWN_URL],
            "hops": [{**h, "url": h["url"][:SHOWN_URL]} for h in result["hops"]]}


def _explain(db: Session, ctx: TenantContext, findings: list[pa.Finding], score: int) -> str | None:
    """Optional text from the AI. Without it (off, limit reached, provider down) the check is still complete."""
    if ai_usage.configured():
        try:
            ai_usage.take(db, ctx.org_id)
        except HTTPException:
            return None
    hider = Hider()
    text = generate_explanation(hider.hide(_findings_to_summary(findings)), score)
    if text is None and ai_usage.configured():
        ai_usage.give_back(db, ctx.org_id)
    return hider.show(text) if text else None


def _save(db: Session, ctx: TenantContext, kind: AnalysisType, preview: str, findings: list[pa.Finding],
          details: dict) -> PhishingAnalysis:
    findings = pa.merge_findings(findings)
    score = pa.compute_risk_score(findings)
    record = PhishingAnalysis(
        user_id=ctx.user_id,
        organization_id=ctx.org_id,
        analysis_type=kind,
        input_preview=preview.replace("\x00", "")[:320],
        risk_score=score,
        risk_level=pa.risk_level_from_score(score),
        findings_json=json.dumps([
            {"severity": f.severity, "title": f.title, "description": f.description, "category": f.category}
            for f in findings]),
        details_json=json.dumps(details),
        ai_explanation=_explain(db, ctx, findings, score),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def analyze_url_for_phishing(db: Session, ctx: TenantContext, url: str, follow_links: bool = False) -> PhishingAnalysis:
    url = ioc_service.refang(url)
    if "://" not in url:
        url = "http://" + url
    url, wrapper = pa.unwrap_url(url)
    own = own_domains(db, ctx.org_id)
    findings = pa.analyze_url(url, own)
    host = pa.url_host(url)
    resolved, more = _follow(db, ctx, [url] if follow_links and host else [], own)
    findings += more
    candidates = [(LookupType.URL, url), (LookupType.IP if is_ip(host) else LookupType.DOMAIN, host)]
    result = resolved.get(url)
    if result:
        final = pa.url_host(result["final_url"])
        candidates += [(LookupType.URL, result["final_url"]),
                       (LookupType.IP if is_ip(final) else LookupType.DOMAIN, final)]
    matches, intel = _match_indicators(db, ctx.org_id, candidates)
    details = {
        "links": [{"url": url[:SHOWN_URL], "text": "", "kind": "text", "wrapper": wrapper, "host": host,
                   "redirects": _shorten(result)}],
        "links_total": 1, "links_followed": bool(resolved), "indicators": matches, "protected_domains": len(own),
    }
    return _save(db, ctx, AnalysisType.URL, url, findings + intel, details)


def analyze_email_for_phishing(db: Session, ctx: TenantContext, raw: str | bytes, follow_links: bool = False,
                               exact_copy: bool = False) -> PhishingAnalysis:
    own = own_domains(db, ctx.org_id)
    p = email_analysis.parse_email(raw)
    findings = email_analysis.email_findings(p, own)
    auth, auth_findings = email_analysis.check_authentication(p, exact_copy, own)
    findings += auth_findings
    # The most suspicious links first, because only a few are followed.
    ranked = sorted(p.links, key=lambda link: -pa.compute_risk_score(pa.analyze_url(link.url, own)))
    resolved, more = _follow(db, ctx, [link.url for link in ranked] if follow_links else [], own)
    findings += more

    candidates = [(LookupType.DOMAIN, p.from_domain), (LookupType.DOMAIN, p.reply_to_domain)]
    for url in [link.url for link in p.links] + [r["final_url"] for r in resolved.values()]:
        host = pa.url_host(url)
        candidates += [(LookupType.URL, url), (LookupType.IP if is_ip(host) else LookupType.DOMAIN, host)]
    candidates += [(LookupType.IP, hop["ip"]) for hop in p.hops if hop["public"]]
    candidates += [(LookupType.HASH, a["sha256"]) for a in p.attachments]
    matches, intel = _match_indicators(db, ctx.org_id, candidates)

    details = {
        "sha256": hashlib.sha256(p.raw).hexdigest(),
        "exact_copy": exact_copy,
        "has_headers": p.has_headers,
        "headers": {"subject": p.subject, "date": p.date, "message_id": p.message_id, "from_name": p.from_name,
                    "from_address": p.from_address, "reply_to": p.reply_to, "return_path": p.return_path},
        "authentication": auth,
        "hops": p.hops,
        "links": [{"url": link.url[:SHOWN_URL], "text": link.text, "kind": link.kind, "wrapper": link.wrapper,
                   "host": pa.url_host(link.url), "redirects": _shorten(resolved.get(link.url))} for link in p.links],
        "links_total": p.links_total,
        "links_followed": bool(resolved),
        "attachments": p.attachments,
        "attachments_total": p.attachments_total,
        "indicators": matches,
        "protected_domains": len(own),
    }
    preview = f"{p.subject or '(no subject)'} - {p.from_address}" if p.from_address else p.text.strip() or "(empty)"
    return _save(db, ctx, AnalysisType.EMAIL, preview, findings + intel, details)
