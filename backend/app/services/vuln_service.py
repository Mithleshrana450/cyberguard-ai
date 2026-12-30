"""
Vulnerability management (Phase 4.2).

* `ingest_scan` turns a completed asset scan into tracked vulnerabilities:
  dedup by fingerprint (asset + location + check id), reopen on regression, mark
  verified when a check that ran no longer detects the issue.
* Manual status changes follow ALLOWED_TRANSITIONS; accepting a risk or
  marking a false positive needs a written reason. Every change writes a
  VulnerabilityEvent and an audit log entry.
* Due dates come from SLA_DAYS by severity (from detection or reopening).
All queries are scoped to the caller's organization.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from fastapi import HTTPException, status
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.asset import Asset
from app.models.organization import MemberStatus, OrganizationMember
from app.models.scan import FindingSeverity, Scan, ScanFinding, ScanStatus
from app.models.user import User
from app.models.vulnerability import KevEntry, Vulnerability, VulnerabilityEvent, VulnSource, VulnStatus
from app.services.audit_log import record_audit_log

SLA_DAYS = {
    FindingSeverity.CRITICAL: 7,
    FindingSeverity.HIGH: 30,
    FindingSeverity.MEDIUM: 90,
    FindingSeverity.LOW: 180,
    FindingSeverity.INFO: None,
}
SEVERITY_RANK = {s: i for i, s in enumerate(
    [FindingSeverity.INFO, FindingSeverity.LOW, FindingSeverity.MEDIUM, FindingSeverity.HIGH, FindingSeverity.CRITICAL]
)}
ACTIVE = (VulnStatus.OPEN, VulnStatus.IN_PROGRESS)
UNRESOLVED = (VulnStatus.OPEN, VulnStatus.IN_PROGRESS, VulnStatus.FIXED)
ALLOWED_TRANSITIONS: dict[VulnStatus, set[VulnStatus]] = {
    VulnStatus.OPEN: {VulnStatus.IN_PROGRESS, VulnStatus.FIXED, VulnStatus.ACCEPTED_RISK, VulnStatus.FALSE_POSITIVE},
    VulnStatus.IN_PROGRESS: {VulnStatus.OPEN, VulnStatus.FIXED, VulnStatus.ACCEPTED_RISK, VulnStatus.FALSE_POSITIVE},
    VulnStatus.FIXED: {VulnStatus.OPEN, VulnStatus.VERIFIED},
    VulnStatus.VERIFIED: {VulnStatus.OPEN},
    VulnStatus.ACCEPTED_RISK: {VulnStatus.OPEN},
    VulnStatus.FALSE_POSITIVE: {VulnStatus.OPEN},
}
REASON_REQUIRED = {VulnStatus.ACCEPTED_RISK, VulnStatus.FALSE_POSITIVE}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE_RE = re.compile(r"^CWE-\d{1,5}$")
MAX_RISK_ACCEPTANCE_DAYS = 365


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def due_for(severity: FindingSeverity, start: datetime | None = None) -> datetime | None:
    days = SLA_DAYS.get(severity)
    return None if days is None else (start or _now()) + timedelta(days=days)


def location_for(check_id: str, target_url: str) -> str:
    """The place a check is about when target_url is scanned. Migration a3c8e5b1d7f2 has a copy of this rule."""
    group = check_id.split(".", 1)[0]
    if group == "dns":
        return ""
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").rstrip(".")
    if parsed.port and parsed.port != {"http": 80, "https": 443}.get(parsed.scheme):
        host = f"{host}:{parsed.port}"
    # Only http://host can show that http://host now leads to HTTPS.
    return (f"{parsed.scheme}://{host}" if group == "https" else host)[:300]


def fingerprint_for(asset_id, check_id: str, location: str = "") -> str:
    parts = [str(asset_id), location, check_id] if location else [str(asset_id), check_id]
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


def _event(db: Session, vuln: Vulnerability, event: str, *, actor=None, from_status=None, to_status=None,
           note: str = "", scan_id=None) -> None:
    db.add(VulnerabilityEvent(
        organization_id=vuln.organization_id, vulnerability_id=vuln.id, actor_user_id=actor, event=event,
        from_status=from_status.value if isinstance(from_status, VulnStatus) else from_status,
        to_status=to_status.value if isinstance(to_status, VulnStatus) else to_status,
        note=note[:4000], scan_id=scan_id,
    ))


def _kev_set(db: Session, cves: list[str]) -> set[str]:
    if not cves:
        return set()
    return {row[0] for row in db.query(KevEntry.cve_id).filter(KevEntry.cve_id.in_(cves))}


# --------------------------------------------------------------------------
# scanner ingestion
# --------------------------------------------------------------------------

def ingest_scan(db: Session, scan: Scan, asset: Asset, actor_user_id=None) -> dict:
    """Create/update vulnerabilities from a completed scan of `asset`. Commits."""
    stats = {"new": 0, "reopened": 0, "still_open": 0, "verified": 0}
    if scan.status != ScanStatus.COMPLETED or scan.asset_id != asset.id:
        return stats
    ran = {g for g in (scan.checks_run or "").split(",") if g}
    now = _now()

    # One entry per check id; the highest severity wins if a check fired twice.
    detected: dict[str, ScanFinding] = {}
    for f in db.query(ScanFinding).filter(ScanFinding.scan_id == scan.id):
        if not f.check_id or f.severity == FindingSeverity.INFO:
            continue
        prev = detected.get(f.check_id)
        if prev is None or SEVERITY_RANK[f.severity] > SEVERITY_RANK[prev.severity]:
            detected[f.check_id] = f

    # Only what this scan can say something about: the same check at the same place.
    existing = {
        v.check_id: v
        for v in db.query(Vulnerability).filter(
            Vulnerability.organization_id == asset.organization_id,
            Vulnerability.asset_id == asset.id,
            Vulnerability.source == VulnSource.SCANNER,
        )
        if v.location == location_for(v.check_id, scan.target_url)
    }

    for check_id, f in detected.items():
        v = existing.get(check_id)
        if v is None:
            v = Vulnerability(
                organization_id=asset.organization_id, asset_id=asset.id,
                fingerprint=fingerprint_for(asset.id, check_id, location_for(check_id, scan.target_url)),
                check_id=check_id, location=location_for(check_id, scan.target_url), source=VulnSource.SCANNER,
                title=f.title, description=f.description, recommendation=f.recommendation, category=f.category,
                severity=f.severity, cwe=f.cwe or "", status=VulnStatus.OPEN, due_at=due_for(f.severity, now),
                first_seen_at=now, last_seen_at=now, last_scan_id=scan.id, occurrences=1,
            )
            db.add(v)
            db.flush()
            _event(db, v, "detected", to_status=VulnStatus.OPEN, note=f"Detected by scan of {scan.target_url}",
                   scan_id=scan.id)
            stats["new"] += 1
            continue

        v.title, v.description, v.recommendation = f.title, f.description, f.recommendation
        if v.severity != f.severity:
            _event(db, v, "severity_changed", note=f"{v.severity.value} -> {f.severity.value} (scanner)",
                   scan_id=scan.id)
            v.severity = f.severity
        v.last_seen_at = now
        v.last_scan_id = scan.id
        v.occurrences = (v.occurrences or 0) + 1
        accepted_expired = (v.status == VulnStatus.ACCEPTED_RISK and v.accepted_until is not None
                            and _aware(v.accepted_until) < now)
        if v.status in (VulnStatus.FIXED, VulnStatus.VERIFIED) or accepted_expired:
            old = v.status
            v.status = VulnStatus.OPEN
            v.resolved_at = None
            v.accepted_until = None
            v.due_at = due_for(v.severity, now)
            note = ("Risk acceptance expired and the issue is still present" if accepted_expired
                    else f"Detected again by scan of {scan.target_url}")
            _event(db, v, "reopened", from_status=old, to_status=VulnStatus.OPEN, note=note, scan_id=scan.id)
            stats["reopened"] += 1
        elif v.status in ACTIVE:
            stats["still_open"] += 1

    for check_id, v in existing.items():
        if check_id in detected or v.status not in UNRESOLVED:
            continue
        if check_id.split(".", 1)[0] not in ran:
            continue  # that check did not run in this scan: no evidence either way
        old = v.status
        v.status = VulnStatus.VERIFIED
        v.resolved_at = v.resolved_at or now
        _event(db, v, "verified", from_status=old, to_status=VulnStatus.VERIFIED,
               note=f"No longer detected by scan of {scan.target_url}", scan_id=scan.id)
        stats["verified"] += 1

    db.commit()
    return stats


# --------------------------------------------------------------------------
# queries
# --------------------------------------------------------------------------

def get(db: Session, ctx: TenantContext, vuln_id) -> Vulnerability:
    return get_owned_or_404(db, Vulnerability, vuln_id, ctx, "Vulnerability")


def list_vulns(db: Session, ctx: TenantContext, *, status_: str | None = None, severity: str | None = None,
               asset_id=None, assignee: str | None = None, overdue: bool = False, kev: bool = False,
               q: str | None = None, limit: int = 100, offset: int = 0) -> tuple[list[Vulnerability], int]:
    query = db.query(Vulnerability).filter(Vulnerability.organization_id == ctx.org_id)
    if status_:
        wanted = []
        for part in status_.split(","):
            part = part.strip()
            if part == "active":
                wanted.extend(ACTIVE)
            elif part == "unresolved":
                wanted.extend(UNRESOLVED)
            elif part:
                try:
                    wanted.append(VulnStatus(part))
                except ValueError:
                    raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Unknown status '{part}'.")
        query = query.filter(Vulnerability.status.in_(set(wanted)))
    if severity:
        try:
            sevs = {FindingSeverity(s.strip()) for s in severity.split(",") if s.strip()}
        except ValueError:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown severity.")
        query = query.filter(Vulnerability.severity.in_(sevs))
    if asset_id:
        query = query.filter(Vulnerability.asset_id == _uuid_or_422(asset_id, "asset_id"))
    if assignee == "unassigned":
        query = query.filter(Vulnerability.assignee_member_id.is_(None))
    elif assignee == "me":
        query = query.filter(Vulnerability.assignee_member_id == ctx.member_id)
    elif assignee:
        query = query.filter(Vulnerability.assignee_member_id == _uuid_or_422(assignee, "assignee"))
    if overdue:
        query = query.filter(Vulnerability.status.in_(ACTIVE), Vulnerability.due_at < _now())
    if kev:
        query = query.filter(Vulnerability.known_exploited.is_(True))
    if q:
        like = f"%{q.strip()[:100]}%"
        query = query.filter(or_(Vulnerability.title.ilike(like), Vulnerability.cve_ids.ilike(like),
                                 Vulnerability.check_id.ilike(like), Vulnerability.location.ilike(like)))
    total = query.count()
    rows = (
        query.order_by(Vulnerability.known_exploited.desc(), _severity_order(), Vulnerability.due_at.asc(),
                       Vulnerability.first_seen_at.desc())
        .offset(offset).limit(limit).all()
    )
    return rows, total


def _severity_order():
    return case(
        {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4},
        value=Vulnerability.severity, else_=5,
    )


def _uuid_or_422(raw, field: str) -> uuid.UUID:
    try:
        return raw if isinstance(raw, uuid.UUID) else uuid.UUID(str(raw))
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Invalid {field}.")


def summary(db: Session, ctx: TenantContext) -> dict:
    base = db.query(Vulnerability).filter(Vulnerability.organization_id == ctx.org_id)
    by_status = {s.value: 0 for s in VulnStatus}
    for st, n in base.with_entities(Vulnerability.status, func.count(Vulnerability.id)).group_by(Vulnerability.status):
        by_status[st.value] = n
    active = base.filter(Vulnerability.status.in_(ACTIVE))
    by_severity = {s.value: 0 for s in FindingSeverity}
    for sev, n in active.with_entities(Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity):
        by_severity[sev.value] = n
    since = _now() - timedelta(days=90)
    verified = base.filter(Vulnerability.status == VulnStatus.VERIFIED, Vulnerability.resolved_at >= since).all()
    durations = [(_aware(v.resolved_at) - _aware(v.first_seen_at)).total_seconds() / 86400 for v in verified
                 if v.resolved_at and v.first_seen_at]
    return {
        "by_status": by_status,
        "active_by_severity": by_severity,
        "active_total": sum(by_severity.values()),
        "overdue": active.filter(Vulnerability.due_at < _now()).count(),
        "known_exploited_active": active.filter(Vulnerability.known_exploited.is_(True)).count(),
        "unassigned_active": active.filter(Vulnerability.assignee_member_id.is_(None)).count(),
        "awaiting_verification": by_status[VulnStatus.FIXED.value],
        "mean_days_to_verify_90d": round(sum(durations) / len(durations), 1) if durations else None,
    }


def events(db: Session, ctx: TenantContext, vuln_id, limit: int = 200) -> list[dict]:
    vuln = get(db, ctx, vuln_id)
    rows = (
        db.query(VulnerabilityEvent, case((User.deleted_at.is_not(None), User.full_name), else_=User.email))
        .outerjoin(User, User.id == VulnerabilityEvent.actor_user_id)
        .filter(VulnerabilityEvent.vulnerability_id == vuln.id, VulnerabilityEvent.organization_id == ctx.org_id)
        .order_by(VulnerabilityEvent.created_at.desc())
        .limit(limit).all()
    )
    return [{
        "id": e.id, "event": e.event, "from_status": e.from_status, "to_status": e.to_status, "note": e.note,
        "scan_id": e.scan_id, "actor_email": email, "created_at": e.created_at,
    } for e, email in rows]


# --------------------------------------------------------------------------
# changes
# --------------------------------------------------------------------------

def _audit(db: Session, ctx: TenantContext, action: str, vuln: Vulnerability, details: str = "") -> None:
    record_audit_log(db, ctx.user_id, action, details=f"{vuln.id} {vuln.title[:120]} {details}"[:2000],
                     organization_id=ctx.org_id, commit=False)


def transition(db: Session, ctx: TenantContext, vuln_id, to_status: VulnStatus, reason: str = "",
               accepted_until: datetime | None = None) -> Vulnerability:
    vuln = get(db, ctx, vuln_id)
    old = vuln.status
    if to_status == old:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Vulnerability is already {old.value}.")
    if to_status not in ALLOWED_TRANSITIONS[old]:
        allowed = ", ".join(sorted(s.value for s in ALLOWED_TRANSITIONS[old]))
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"Cannot change status from {old.value} to {to_status.value}. Allowed: {allowed}.")
    reason = (reason or "").strip()
    if to_status in REASON_REQUIRED and len(reason) < 5:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "A reason of at least 5 characters is required for this status.")
    now = _now()
    if to_status == VulnStatus.ACCEPTED_RISK:
        if accepted_until is not None:
            accepted_until = _aware(accepted_until)
            if accepted_until <= now or accepted_until > now + timedelta(days=MAX_RISK_ACCEPTANCE_DAYS):
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                    f"accepted_until must be in the future and within {MAX_RISK_ACCEPTANCE_DAYS} days.")
        vuln.accepted_until = accepted_until
    else:
        vuln.accepted_until = None
    if to_status == VulnStatus.OPEN:
        vuln.resolved_at = None
        vuln.due_at = due_for(vuln.severity, now)
    elif to_status in (VulnStatus.FIXED, VulnStatus.VERIFIED, VulnStatus.FALSE_POSITIVE, VulnStatus.ACCEPTED_RISK):
        vuln.resolved_at = vuln.resolved_at or now
    vuln.status = to_status
    vuln.status_reason = reason[:4000] if to_status in REASON_REQUIRED or reason else vuln.status_reason
    note = reason
    if to_status == VulnStatus.ACCEPTED_RISK and vuln.accepted_until:
        note = f"{reason} (until {vuln.accepted_until.date()})"
    _event(db, vuln, "status_changed", actor=ctx.user_id, from_status=old, to_status=to_status, note=note)
    _audit(db, ctx, "vulnerability.status_changed", vuln, f"{old.value}->{to_status.value}")
    db.commit()
    db.refresh(vuln)
    return vuln


def _active_member_or_422(db: Session, ctx: TenantContext, member_id) -> uuid.UUID:
    mid = _uuid_or_422(member_id, "assignee_member_id")
    member = db.query(OrganizationMember).filter(
        OrganizationMember.id == mid, OrganizationMember.organization_id == ctx.org_id,
        OrganizationMember.status == MemberStatus.ACTIVE,
    ).first()
    if member is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Assignee must be an active member of this organization.")
    return member.id


def update(db: Session, ctx: TenantContext, vuln_id, changes: dict) -> Vulnerability:
    vuln = get(db, ctx, vuln_id)
    notes = []
    if "assignee_member_id" in changes:
        new = changes["assignee_member_id"]
        new_id = _active_member_or_422(db, ctx, new) if new else None
        if new_id != vuln.assignee_member_id:
            vuln.assignee_member_id = new_id
            label = "unassigned"
            if new_id:
                label = db.query(User.email).join(OrganizationMember, OrganizationMember.user_id == User.id).filter(
                    OrganizationMember.id == new_id).scalar() or str(new_id)
            notes.append(f"assignee {label}")
            _event(db, vuln, "assigned", actor=ctx.user_id, note=label)
    if "due_at" in changes:
        due = _aware(changes["due_at"]) if changes["due_at"] else None
        vuln.due_at = due
        notes.append(f"due {due.date() if due else 'cleared'}")
        _event(db, vuln, "due_changed", actor=ctx.user_id, note=str(due.date()) if due else "cleared")
    if changes.get("severity"):
        sev = FindingSeverity(changes["severity"])
        if sev != vuln.severity:
            _event(db, vuln, "severity_changed", actor=ctx.user_id, note=f"{vuln.severity.value} -> {sev.value}")
            notes.append(f"severity {vuln.severity.value}->{sev.value}")
            vuln.severity = sev
    if notes:
        _audit(db, ctx, "vulnerability.updated", vuln, "; ".join(notes))
        db.commit()
        db.refresh(vuln)
    return vuln


def comment(db: Session, ctx: TenantContext, vuln_id, note: str) -> None:
    vuln = get(db, ctx, vuln_id)
    note = (note or "").strip()
    if not note:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Comment cannot be empty.")
    _event(db, vuln, "comment", actor=ctx.user_id, note=note)
    db.commit()


def _clean_cves(raw) -> list[str]:
    items = raw if isinstance(raw, list) else str(raw or "").replace(";", ",").split(",")
    out = []
    for item in items:
        cve = str(item).strip().upper()
        if not cve:
            continue
        if not CVE_RE.match(cve):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"'{cve[:30]}' is not a valid CVE id (CVE-YYYY-NNNN).")
        if cve not in out:
            out.append(cve)
    if len(out) > 20:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "At most 20 CVE ids.")
    return out


def create_manual(db: Session, ctx: TenantContext, data: dict) -> Vulnerability:
    asset_id = None
    if data.get("asset_id"):
        asset_id = get_owned_or_404(db, Asset, data["asset_id"], ctx, "Asset").id
    cves = _clean_cves(data.get("cve_ids"))
    cwe = (data.get("cwe") or "").strip().upper()
    if cwe and not CWE_RE.match(cwe):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "cwe must look like CWE-79.")
    severity = FindingSeverity(data["severity"])
    now = _now()
    vuln = Vulnerability(
        organization_id=ctx.org_id, asset_id=asset_id, fingerprint=hashlib.sha256(f"manual:{uuid.uuid4()}".encode()).hexdigest(),
        check_id="manual", source=VulnSource.MANUAL, title=data["title"].strip(),
        description=(data.get("description") or "").strip(), recommendation=(data.get("recommendation") or "").strip(),
        severity=severity, cvss_score=data.get("cvss_score"), cve_ids=",".join(cves), cwe=cwe,
        known_exploited=bool(_kev_set(db, cves)), status=VulnStatus.OPEN, due_at=due_for(severity, now),
        first_seen_at=now, last_seen_at=now,
    )
    if data.get("assignee_member_id"):
        vuln.assignee_member_id = _active_member_or_422(db, ctx, data["assignee_member_id"])
    db.add(vuln)
    db.flush()
    _event(db, vuln, "created", actor=ctx.user_id, to_status=VulnStatus.OPEN, note="Reported manually")
    _audit(db, ctx, "vulnerability.created", vuln, f"severity={severity.value} cves={vuln.cve_ids}")
    db.commit()
    db.refresh(vuln)
    return vuln


def refresh_kev_flags(db: Session) -> int:
    """Re-evaluate known_exploited for every vulnerability with CVE ids. Returns rows changed. Commits."""
    kev = {row[0] for row in db.query(KevEntry.cve_id)}
    changed = 0
    for v in db.query(Vulnerability).filter(Vulnerability.cve_ids != ""):
        flag = any(c in kev for c in v.cve_ids.split(","))
        if flag != v.known_exploited:
            v.known_exploited = flag
            changed += 1
            _event(db, v, "kev_flag", note="Listed in CISA KEV" if flag else "No longer listed in CISA KEV")
    db.commit()
    return changed


EXPORT_FIELDS = ["id", "title", "severity", "status", "asset", "location", "cve_ids", "cwe", "known_exploited", "assignee",
                 "due_at", "first_seen_at", "last_seen_at", "resolved_at", "occurrences", "source", "check_id"]


def export_rows(db: Session, ctx: TenantContext) -> list[dict]:
    rows = (
        db.query(Vulnerability, Asset.identifier, User.email)
        .outerjoin(Asset, Asset.id == Vulnerability.asset_id)
        .outerjoin(OrganizationMember, OrganizationMember.id == Vulnerability.assignee_member_id)
        .outerjoin(User, User.id == OrganizationMember.user_id)
        .filter(Vulnerability.organization_id == ctx.org_id)
        .order_by(Vulnerability.first_seen_at.desc())
        .limit(10000).all()
    )
    out = []
    for v, ident, email in rows:
        out.append({
            "id": str(v.id), "title": v.title, "severity": v.severity.value, "status": v.status.value,
            "asset": ident or "", "location": v.location, "cve_ids": v.cve_ids, "cwe": v.cwe, "known_exploited": "yes" if v.known_exploited else "no",
            "assignee": email or "", "due_at": v.due_at.isoformat() if v.due_at else "",
            "first_seen_at": v.first_seen_at.isoformat() if v.first_seen_at else "",
            "last_seen_at": v.last_seen_at.isoformat() if v.last_seen_at else "",
            "resolved_at": v.resolved_at.isoformat() if v.resolved_at else "", "occurrences": v.occurrences,
            "source": v.source.value, "check_id": v.check_id,
        })
    return out
