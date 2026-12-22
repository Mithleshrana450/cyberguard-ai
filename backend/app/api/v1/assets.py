"""
Asset Intelligence API (organization-scoped).

Reading needs `assets:read`; creating, editing, importing and verification
need `assets:manage`. Scanning a verified asset still needs `scans:run`
(POST /scanner/scans).
"""

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.permissions import ASSETS_MANAGE, ASSETS_READ
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.asset import (
    VERIFIABLE_TYPES,
    Asset,
    AssetStatus,
    AssetType,
    AssetVerification,
    VerificationStatus,
)
from app.schemas.asset import (
    AssetCreate,
    AssetHistoryResponse,
    AssetResponse,
    AssetUpdate,
    ChallengeResponse,
    ImportResult,
    VerificationStart,
    VerificationStateResponse,
)
from app.services import asset_service as svc

router = APIRouter(prefix="/assets", tags=["Asset Intelligence"])


def asset_out(asset: Asset) -> AssetResponse:
    current = svc.verification_is_current(asset)
    return AssetResponse(
        id=asset.id,
        name=asset.name,
        asset_type=asset.asset_type,
        identifier=asset.identifier,
        hostname=asset.hostname,
        environment=asset.environment,
        criticality=asset.criticality,
        status=asset.status,
        tags=[t for t in (asset.tags or "").split(",") if t],
        description=asset.description or "",
        department_id=asset.department_id,
        owner_user_id=asset.owner_user_id,
        verification_status=asset.verification_status,
        verification_method=asset.verification_method,
        verified_at=asset.verified_at,
        verification_current=current,
        scannable=bool(current and asset.status == AssetStatus.ACTIVE and asset.asset_type in VERIFIABLE_TYPES),
        risk_score=asset.risk_score,
        last_scanned_at=asset.last_scanned_at,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


def challenge_out(asset: Asset, ch: AssetVerification | None) -> ChallengeResponse | None:
    if ch is None:
        return None
    return ChallengeResponse(
        id=ch.id, method=ch.method, status=ch.status, attempts=ch.attempts, last_error=ch.last_error,
        expires_at=ch.expires_at, last_checked_at=ch.last_checked_at,
        instructions=svc.challenge_instructions(asset, ch),
    )


@router.get("", response_model=list[AssetResponse])
def list_assets(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(ASSETS_READ)),
    asset_type: AssetType | None = None,
    verification: VerificationStatus | None = None,
    status_filter: AssetStatus | None = Query(default=None, alias="status"),
    q: str | None = Query(default=None, max_length=100),
    limit: int = Query(200, ge=1, le=500),
):
    rows = svc.list_assets(db, ctx, asset_type=asset_type, verification=verification, status_=status_filter,
                           search=q, limit=limit)
    return [asset_out(a) for a in rows]


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE))
):
    return asset_out(svc.create_asset(db, ctx, payload.model_dump()))


@router.post(
    "/import",
    response_model=ImportResult,
    dependencies=[Depends(rate_limit("asset_import", 20, 3600))],
)
async def import_assets(
    file: UploadFile = File(...),
    dry_run: bool = Query(False),
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE)),
):
    raw = await file.read(svc.CSV_MAX_BYTES + 1)
    return svc.import_csv(db, ctx, raw, dry_run=dry_run)


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(asset_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_READ))):
    return asset_out(get_owned_or_404(db, Asset, asset_id, ctx, "Asset"))


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: str,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE)),
):
    return asset_out(svc.update_asset(db, ctx, asset_id, payload.model_dump(exclude_unset=True)))


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE))):
    svc.delete_asset(db, ctx, asset_id)


@router.get("/{asset_id}/history", response_model=list[AssetHistoryResponse])
def get_history(asset_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_READ))):
    return svc.asset_history(db, ctx, asset_id)


@router.get("/{asset_id}/verification", response_model=VerificationStateResponse)
def get_verification(
    asset_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_READ))
):
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    return VerificationStateResponse(asset=asset_out(asset), challenge=challenge_out(asset, svc.pending_challenge(db, ctx, asset)))


@router.post("/{asset_id}/verification", response_model=VerificationStateResponse, status_code=status.HTTP_201_CREATED)
def start_verification(
    asset_id: str,
    payload: VerificationStart,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE)),
):
    asset, ch = svc.start_verification(db, ctx, asset_id, payload.method)
    return VerificationStateResponse(asset=asset_out(asset), challenge=challenge_out(asset, ch))


@router.post(
    "/{asset_id}/verification/check",
    response_model=VerificationStateResponse,
    dependencies=[Depends(rate_limit("asset_verify_check", 30, 600))],
)
def check_verification(
    asset_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE))
):
    asset, ch, ok = svc.check_verification(db, ctx, asset_id)
    return VerificationStateResponse(asset=asset_out(asset), challenge=challenge_out(asset, ch), verified=ok)


@router.delete("/{asset_id}/verification", response_model=AssetResponse)
def revoke_verification(
    asset_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ASSETS_MANAGE))
):
    return asset_out(svc.revoke_verification(db, ctx, asset_id))
