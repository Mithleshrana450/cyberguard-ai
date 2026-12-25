"""The dashboard of the current organization (Phase 5.4)."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.permissions import DASHBOARD_READ
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.schemas.dashboard import DashboardSummary, Range
from app.services import security_metrics

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def get_dashboard_summary(range: Range = "7d", db: Session = Depends(get_db),  # noqa: A002 - name in the URL
                          ctx: TenantContext = Depends(require_perm(DASHBOARD_READ))):
    return security_metrics.dashboard(db, ctx, range)
