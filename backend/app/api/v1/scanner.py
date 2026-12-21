from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.permissions import SCANS_READ, SCANS_RUN
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.core.rate_limit import rate_limit
from app.db.session import get_db
from app.models.scan import Scan
from app.schemas.scanner import ScanListItem, ScanRequest, ScanResponse
from app.services.scanner_service import run_scan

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
    try:
        scan = run_scan(db, ctx.user_id, payload.target_url, organization_id=ctx.org_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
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
