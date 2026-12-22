from fastapi import APIRouter, Depends, status, Query
from sqlalchemy.orm import Session

from app.core.rate_limit import rate_limit
from app.core.permissions import PHISHING_ANALYZE, PHISHING_READ
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.models.phishing import PhishingAnalysis
from app.schemas.phishing import EmailAnalysisRequest, PhishingAnalysisResponse, UrlAnalysisRequest
from app.services.phishing_service import analyze_email_for_phishing, analyze_url_for_phishing

router = APIRouter(prefix="/phishing", tags=["Phishing Detection"])


@router.post(
    "/analyze-url",
    response_model=PhishingAnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("phishing_analyze", 30, 300))],
)
def analyze_url(
    payload: UrlAnalysisRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_ANALYZE)),
):
    return analyze_url_for_phishing(db, ctx.user_id, payload.url, organization_id=ctx.org_id)


@router.post(
    "/analyze-email",
    response_model=PhishingAnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("phishing_analyze", 30, 300))],
)
def analyze_email(
    payload: EmailAnalysisRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_ANALYZE)),
):
    return analyze_email_for_phishing(db, ctx.user_id, payload.raw_email, organization_id=ctx.org_id)


@router.get("/history", response_model=list[PhishingAnalysisResponse])
def get_history(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    return (
        db.query(PhishingAnalysis)
        .filter(PhishingAnalysis.organization_id == ctx.org_id)
        .order_by(PhishingAnalysis.created_at.desc())
        .limit(limit)
        .all()
    )
