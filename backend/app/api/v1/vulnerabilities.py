"""Vulnerability management API (Phase 4.2). Tenant-scoped; see vuln_service."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.core.deps import require_role
from app.core.permissions import SCANS_RUN, VULNS_MANAGE, VULNS_READ
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.asset import Asset
from app.models.organization import OrganizationMember
from app.models.scan import Scan
from app.models.user import User, UserRole
from app.models.vulnerability import Vulnerability, VulnSource
from app.schemas.jobs import JobResponse
from app.schemas.vulnerability import (
    CommentCreate, RetestRequest, StatusChange, VulnerabilityCreate, VulnerabilityEventResponse,
    VulnerabilityList, VulnerabilityResponse, VulnerabilityUpdate,
)
from app.services import job_runner, kev_service, plan_service, vuln_service
from app.services.asset_service import authorize_scan_target
from app.services.audit_log import record_audit_log
from app.services.csv_export import dicts_to_csv

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability management"])


def _serialize(db: Session, rows: list[Vulnerability]) -> list[VulnerabilityResponse]:
    asset_ids = {v.asset_id for v in rows if v.asset_id}
    member_ids = {v.assignee_member_id for v in rows if v.assignee_member_id}
    idents = dict(db.query(Asset.id, Asset.identifier).filter(Asset.id.in_(asset_ids))) if asset_ids else {}
    emails = dict(
        db.query(OrganizationMember.id, User.email).join(User, User.id == OrganizationMember.user_id)
        .filter(OrganizationMember.id.in_(member_ids))
    ) if member_ids else {}
    now = datetime.now(timezone.utc)
    out = []
    for v in rows:
        due = vuln_service._aware(v.due_at)
        out.append(VulnerabilityResponse(
            id=v.id, asset_id=v.asset_id, asset_identifier=idents.get(v.asset_id), check_id=v.check_id,
            source=v.source, title=v.title, description=v.description, recommendation=v.recommendation,
            category=v.category, severity=v.severity, cvss_score=v.cvss_score,
            cve_ids=[c for c in (v.cve_ids or "").split(",") if c], cwe=v.cwe or "",
            known_exploited=v.known_exploited, status=v.status, status_reason=v.status_reason or "",
            accepted_until=v.accepted_until, assignee_member_id=v.assignee_member_id,
            assignee_email=emails.get(v.assignee_member_id), due_at=v.due_at,
            overdue=bool(due and due < now and v.status in vuln_service.ACTIVE), occurrences=v.occurrences,
            first_seen_at=v.first_seen_at, last_seen_at=v.last_seen_at, resolved_at=v.resolved_at,
            last_scan_id=v.last_scan_id,
        ))
    return out


@router.get("", response_model=VulnerabilityList)
def list_vulnerabilities(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(VULNS_READ)),
    status_: str | None = Query(None, alias="status", description="Comma list; also 'active' or 'unresolved'."),
    severity: str | None = Query(None, description="Comma list of severities."),
    asset_id: str | None = None,
    assignee: str | None = Query(None, description="'me', 'unassigned' or a member id."),
    overdue: bool = False,
    kev: bool = False,
    q: str | None = Query(None, max_length=100),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    rows, total = vuln_service.list_vulns(db, ctx, status_=status_, severity=severity, asset_id=asset_id,
                                          assignee=assignee, overdue=overdue, kev=kev, q=q, limit=limit,
                                          offset=offset)
    return VulnerabilityList(items=_serialize(db, rows), total=total)


@router.get("/summary")
def vulnerability_summary(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(VULNS_READ))):
    return {**vuln_service.summary(db, ctx), "kev_catalog": kev_service.status_info(db)}


def _csv_safe(value):
    """Neutralize spreadsheet formula injection in exported text cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@router.get("/export.csv")
def export_vulnerabilities(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(VULNS_READ))):
    rows = [{k: _csv_safe(v) for k, v in r.items()} for r in vuln_service.export_rows(db, ctx)]
    record_audit_log(db, ctx.user_id, "vulnerability.exported", details=f"{len(rows)} rows", organization_id=ctx.org_id)
    body = dicts_to_csv(rows) or ",".join(vuln_service.EXPORT_FIELDS) + "\n"
    return Response(content=body, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="vulnerabilities.csv"',
                             "Cache-Control": "no-store"})


@router.post("", response_model=VulnerabilityResponse, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("vuln_write", 120, 600))])
def create_vulnerability(payload: VulnerabilityCreate, db: Session = Depends(get_db),
                         ctx: TenantContext = Depends(require_perm(VULNS_MANAGE))):
    vuln = vuln_service.create_manual(db, ctx, payload.model_dump())
    return _serialize(db, [vuln])[0]


@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
def get_vulnerability(vuln_id: str, db: Session = Depends(get_db),
                      ctx: TenantContext = Depends(require_perm(VULNS_READ))):
    return _serialize(db, [vuln_service.get(db, ctx, vuln_id)])[0]


@router.patch("/{vuln_id}", response_model=VulnerabilityResponse,
              dependencies=[Depends(rate_limit("vuln_write", 120, 600))])
def update_vulnerability(vuln_id: str, payload: VulnerabilityUpdate, db: Session = Depends(get_db),
                         ctx: TenantContext = Depends(require_perm(VULNS_MANAGE))):
    vuln = vuln_service.update(db, ctx, vuln_id, payload.model_dump(exclude_unset=True))
    return _serialize(db, [vuln])[0]


@router.post("/{vuln_id}/status", response_model=VulnerabilityResponse,
             dependencies=[Depends(rate_limit("vuln_write", 120, 600))])
def change_status(vuln_id: str, payload: StatusChange, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(VULNS_MANAGE))):
    vuln = vuln_service.transition(db, ctx, vuln_id, payload.status, payload.reason, payload.accepted_until)
    return _serialize(db, [vuln])[0]


@router.post("/{vuln_id}/comments", status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("vuln_write", 120, 600))])
def add_comment(vuln_id: str, payload: CommentCreate, db: Session = Depends(get_db),
                ctx: TenantContext = Depends(require_perm(VULNS_MANAGE))):
    vuln_service.comment(db, ctx, vuln_id, payload.note)
    return {"ok": True}


@router.get("/{vuln_id}/events", response_model=list[VulnerabilityEventResponse])
def list_events(vuln_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(VULNS_READ))):
    return vuln_service.events(db, ctx, vuln_id)


@router.post("/{vuln_id}/retest", response_model=JobResponse, status_code=status.HTTP_202_ACCEPTED,
             dependencies=[Depends(rate_limit("scan_create", 10, 600))])
def retest(vuln_id: str, payload: RetestRequest, db: Session = Depends(get_db),
           ctx: TenantContext = Depends(require_perm(VULNS_MANAGE))):
    """Re-scan the asset to verify a fix. Requires permission to run scans and
    the same authorization gate as any scan."""
    if not ctx.has(SCANS_RUN):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You need permission to run scans to retest.")
    vuln = vuln_service.get(db, ctx, vuln_id)
    if vuln.source != VulnSource.SCANNER or not vuln.asset_id:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "Only scanner findings can be retested. Update the status of manual findings instead.")
    asset = get_owned_or_404(db, Asset, vuln.asset_id, ctx, "Asset")
    target = None
    if vuln.last_scan_id:
        last = db.query(Scan).filter(Scan.id == vuln.last_scan_id, Scan.organization_id == ctx.org_id).first()
        target = last.target_url if last else None
    target = target or f"https://{asset.hostname}"
    authorize_scan_target(db, ctx, target, asset.id, payload.authorization_confirmed)
    plan_service.assert_can_scan(db, ctx.org_id)
    record_audit_log(db, ctx.user_id, "scan.started",
                     details=f"{target} (retest of vulnerability {vuln.id}; authorization confirmed by user)",
                     organization_id=ctx.org_id)
    return job_runner.enqueue_scan(db, ctx, asset, target)


@router.post("/kev/sync")
def sync_kev(db: Session = Depends(get_db), current_user: User = Depends(require_role(UserRole.ADMIN))):
    """Platform admin: download the CISA KEV catalog now."""
    try:
        result = kev_service.sync(db)
    except kev_service.KevSyncError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    record_audit_log(db, current_user.id, "kev.synced", details=str(result))
    return result
