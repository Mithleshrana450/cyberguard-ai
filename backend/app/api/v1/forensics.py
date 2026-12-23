import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.permissions import FORENSICS_READ, FORENSICS_WRITE
from app.core.rate_limit import rate_limit
from app.core.redis_client import get_redis
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.forensics import ForensicsRecord
from app.schemas.forensics import ForensicsRecordResponse, IntegrityCheckResponse
from app.services.case_service import visible_records
from app.services.forensics_service import analyze_upload, verify_integrity

router = APIRouter(prefix="/forensics", tags=["Digital Forensics"])


@router.post(
    "/analyze",
    response_model=ForensicsRecordResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("forensics_analyze", 20, 600))],
)
def analyze_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
    ctx: TenantContext = Depends(require_perm(FORENSICS_WRITE)),
):
    return analyze_upload(db, redis_client, ctx, file)


@router.get("/analyses", response_model=list[ForensicsRecordResponse])
def list_analyses(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(FORENSICS_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    return (
        visible_records(db, ctx)
        .order_by(ForensicsRecord.created_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/analyses/{record_id}", response_model=ForensicsRecordResponse)
def get_analysis(
    record_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(FORENSICS_READ))
):
    record = get_owned_or_404(db, ForensicsRecord, record_id, ctx, "Forensics record")
    if visible_records(db, ctx).filter(ForensicsRecord.id == record.id).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Forensics record not found.")
    return record


@router.post(
    "/analyses/{record_id}/verify",
    response_model=IntegrityCheckResponse,
    dependencies=[Depends(rate_limit("forensics_verify", 30, 600))],
)
def verify_file_integrity(
    record_id: str,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(FORENSICS_READ)),
):
    try:
        record_uuid = uuid.UUID(record_id)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Forensics record not found.")

    return verify_integrity(db, ctx, record_uuid, file)
