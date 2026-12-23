from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.permissions import PHISHING_ANALYZE, PHISHING_READ
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.phishing import PhishingAnalysis
from app.schemas.phishing import (EmailAnalysisRequest, PhishingAnalysisDetail, PhishingAnalysisResponse,
                                  UrlAnalysisRequest)
from app.services.phishing_service import analyze_email_for_phishing, analyze_url_for_phishing

router = APIRouter(prefix="/phishing", tags=["Phishing Detection"])

MAX_EMAIL_FILE_BYTES = 10 * 1024 * 1024
_analyze_limit = Depends(rate_limit("phishing_analyze", 30, 300))


@router.post("/analyze-url", response_model=PhishingAnalysisDetail, status_code=status.HTTP_201_CREATED,
             dependencies=[_analyze_limit])
def analyze_url(
    payload: UrlAnalysisRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_ANALYZE)),
):
    return analyze_url_for_phishing(db, ctx, payload.url, follow_links=payload.follow_links)


@router.post("/analyze-email", response_model=PhishingAnalysisDetail, status_code=status.HTTP_201_CREATED,
             dependencies=[_analyze_limit])
def analyze_email(
    payload: EmailAnalysisRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_ANALYZE)),
):
    return analyze_email_for_phishing(db, ctx, payload.raw_email, follow_links=payload.follow_links)


@router.post("/analyze-file", response_model=PhishingAnalysisDetail, status_code=status.HTTP_201_CREATED,
             dependencies=[_analyze_limit])
def analyze_file(
    file: UploadFile = File(...),
    follow_links: bool = Form(False),
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_ANALYZE)),
):
    """An original .eml file. Read in memory; neither the file nor its attachments are stored."""
    data = file.file.read(MAX_EMAIL_FILE_BYTES + 1)
    if len(data) > MAX_EMAIL_FILE_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "The email file is larger than 10 MB.")
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "Outlook .msg files are not supported. Save the message as .eml, or paste its source.")
    if not data.strip() or b"\x00" in data[:2048]:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "This is not an .eml email file.")
    return analyze_email_for_phishing(db, ctx, data, follow_links=follow_links, exact_copy=True)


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


@router.get("/analyses/{analysis_id}", response_model=PhishingAnalysisDetail)
def get_analysis(
    analysis_id: str,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(PHISHING_READ)),
):
    return get_owned_or_404(db, PhishingAnalysis, analysis_id, ctx, "Phishing analysis")
