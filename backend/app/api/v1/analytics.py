from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.permissions import ANALYTICS_READ
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.services.analytics_service import gather_analytics

router = APIRouter(prefix="/analytics", tags=["Analytics"])


@router.get("/summary")
def get_analytics_summary(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(ANALYTICS_READ)),
    days: int = Query(30),
):
    days = max(1, min(days, 90))
    return gather_analytics(db, ctx.org_id, days)
