from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.permissions import SCANS_READ, SCANS_RUN
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.core.rate_limit import rate_limit
from app.db.session import get_db
from app.models.scan import Scan
from app.schemas.scanner import ScanListItem, ScanRequest, ScanResponse
from app.services.asset_analysis import host_is_covered
from app.services import plan_service
from app.services.asset_service import authorize_scan_target, record_scan_result
from app.services.audit_log import record_audit_log
from app.services.scanner_service import _validate_target_url, run_scan

router = APIRouter(prefix="/scanner", tags=["Website Scanner"])


@router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("scan_create", 10, 600))],
)
def create_scan(
    payload: ScanRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SCANS_RUN)),
):
    # Syntax/SSRF validation first, then the ownership gate (Phase 3.4).
    try:
        target = _validate_target_url(payload.target_url)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    asset = authorize_scan_target(db, ctx, target, payload.asset_id, payload.authorization_confirmed)
    plan_service.assert_can_scan(db, ctx.org_id)
    record_audit_log(
        db, ctx.user_id, "scan.started",
        details=f"{target} (asset {asset.identifier}; authorization confirmed by user)",
        organization_id=ctx.org_id,
    )

    def _allowed(host: str) -> bool:
        return host_is_covered(host, asset.hostname, asset.asset_type, asset.verification_method)

    scan = run_scan(db, ctx.user_id, target, organization_id=ctx.org_id, asset_id=asset.id, host_allowed=_allowed)
    record_scan_result(db, ctx, asset, scan)
    db.refresh(scan)
    return scan


@router.get("/scans", response_model=list[ScanListItem])
def list_scans(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SCANS_READ)),
    limit: int = Query(100, ge=1, le=200),
):
    return (
        db.query(Scan)
        .filter(Scan.organization_id == ctx.org_id)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_READ))):
    return get_owned_or_404(db, Scan, scan_id, ctx, "Scan")
