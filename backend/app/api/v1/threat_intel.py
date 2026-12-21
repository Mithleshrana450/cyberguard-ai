from fastapi import APIRouter, Depends, status, Query
from sqlalchemy.orm import Session

from app.core.permissions import INTEL_QUERY, INTEL_READ
from app.core.tenancy import TenantContext, require_perm
from app.core.rate_limit import rate_limit
from app.core.redis_client import get_redis
from app.db.session import get_db
from app.models.threat_intel import ThreatLookup
from app.schemas.threat_intel import LookupRequest, LookupResponse
from app.services.threat_intel_service import run_lookup

router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])


@router.post(
    "/lookup",
    response_model=LookupResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("intel_lookup", 30, 300))],
)
def create_lookup(
    payload: LookupRequest,
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
    ctx: TenantContext = Depends(require_perm(INTEL_QUERY)),
):
    return run_lookup(db, redis_client, ctx.user_id, payload.lookup_type, payload.value, organization_id=ctx.org_id)


@router.get("/history", response_model=list[LookupResponse])
def get_lookup_history(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INTEL_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    return (
        db.query(ThreatLookup)
        .filter(ThreatLookup.organization_id == ctx.org_id)
        .order_by(ThreatLookup.created_at.desc())
        .limit(limit)
        .all()
    )
