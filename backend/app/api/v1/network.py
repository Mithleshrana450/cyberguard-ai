from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.permissions import NETWORK_READ, NETWORK_SCAN
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.network import NetworkScan
from app.schemas.network import NetworkScanListItem, NetworkScanRequest, NetworkScanResponse
from app.services.network_service import run_network_scan

router = APIRouter(prefix="/network", tags=["Network Monitoring"])


@router.post("/scan", response_model=NetworkScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: NetworkScanRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(NETWORK_SCAN)),
):
    return run_network_scan(db, ctx.user_id, payload.target_range, organization_id=ctx.org_id)


@router.get("/scans", response_model=list[NetworkScanListItem])
def list_scans(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(NETWORK_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    return (
        db.query(NetworkScan)
        .filter(NetworkScan.organization_id == ctx.org_id)
        .order_by(NetworkScan.created_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/scans/{scan_id}", response_model=NetworkScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return get_owned_or_404(db, NetworkScan, scan_id, ctx, "Scan")
