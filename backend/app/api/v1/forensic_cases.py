from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.permissions import FORENSICS_READ, FORENSICS_WRITE, REPORTS_EXPORT
from app.core.rate_limit import rate_limit
from app.core.redis_client import get_redis
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.schemas import forensic_cases as s
from app.services import case_service, custody_log
from app.services.forensics_service import read_upload

router = APIRouter(prefix="/forensics", tags=["Digital Forensics"])
_read = Depends(require_perm(FORENSICS_READ))
_write = Depends(require_perm(FORENSICS_WRITE))
_write_limit = [Depends(rate_limit("forensic_case_write", 120, 600))]
_upload_limit = [Depends(rate_limit("forensics_analyze", 20, 600))]


@router.get("/assignees", response_model=list[s.Assignee])
def assignees(db: Session = Depends(get_db), ctx: TenantContext = _write):
    return case_service.list_assignees(db, ctx)


@router.get("/cases", response_model=list[s.CaseSummary])
def list_cases(
    state: Literal["active", "open", "on_hold", "closed"] | None = Query(None, alias="status"),
    q: str | None = Query(None, max_length=100), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db), ctx: TenantContext = _read,
):
    return case_service.list_cases(db, ctx, state, q, limit, offset)


@router.post("/cases", response_model=s.CaseDetail, status_code=status.HTTP_201_CREATED, dependencies=_write_limit)
def create_case(payload: s.CaseCreate, db: Session = Depends(get_db), ctx: TenantContext = _write):
    return case_service.case_detail(db, ctx, case_service.create_case(db, ctx, payload))


@router.get("/cases/{case_id}", response_model=s.CaseDetail)
def get_case(case_id: str, db: Session = Depends(get_db), ctx: TenantContext = _read):
    return case_service.open_case(db, ctx, case_id)


@router.patch("/cases/{case_id}", response_model=s.CaseDetail, dependencies=_write_limit)
def update_case(case_id: str, payload: s.CaseUpdate, db: Session = Depends(get_db), ctx: TenantContext = _write):
    case = case_service.update_case(db, ctx, case_id, payload.model_dump(exclude_unset=True))
    return case_service.case_detail(db, ctx, case)


@router.post("/cases/{case_id}/close", response_model=s.CaseDetail, dependencies=_write_limit)
def close_case(case_id: str, payload: s.CaseClose, db: Session = Depends(get_db), ctx: TenantContext = _write):
    return case_service.case_detail(db, ctx, case_service.close_case(db, ctx, case_id, payload.summary))


@router.post("/cases/{case_id}/reopen", response_model=s.CaseDetail, dependencies=_write_limit)
def reopen_case(case_id: str, payload: s.CaseReopen, db: Session = Depends(get_db), ctx: TenantContext = _write):
    return case_service.case_detail(db, ctx, case_service.reopen_case(db, ctx, case_id, payload.reason))


@router.post("/cases/{case_id}/members", response_model=s.CaseDetail, dependencies=_write_limit)
def add_member(case_id: str, payload: s.MemberAdd, db: Session = Depends(get_db), ctx: TenantContext = _write):
    return case_service.case_detail(db, ctx, case_service.add_member(db, ctx, case_id, payload.user_id))


@router.delete("/cases/{case_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=_write_limit)
def remove_member(case_id: str, user_id: str, db: Session = Depends(get_db), ctx: TenantContext = _write):
    case_service.remove_member(db, ctx, case_id, user_id)


@router.post("/cases/{case_id}/evidence", response_model=s.CaseDetail, status_code=status.HTTP_201_CREATED,
             dependencies=_upload_limit)
def upload_evidence(
    case_id: str, file: UploadFile = File(...), source: str = Form(min_length=1, max_length=300, pattern=r"\S"),
    collected_by: str = Form(min_length=1, max_length=200, pattern=r"\S"), collected_at: datetime = Form(...),
    description: str = Form("", max_length=2000),
    db: Session = Depends(get_db), redis_client=Depends(get_redis), ctx: TenantContext = _write,
):
    """Hashes and details are kept; the file itself is not stored."""
    case_service.get_case(db, ctx, case_id)
    case_service.add_evidence_file(
        db, ctx, case_id, file.filename or "unknown", read_upload(file), redis_client, source=source.strip(),
        collected_by=collected_by.strip(), collected_at=collected_at, description=description)
    return case_service.case_detail(db, ctx, case_service.get_case(db, ctx, case_id))


@router.post("/cases/{case_id}/evidence/existing", response_model=s.CaseDetail, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def add_existing(case_id: str, payload: s.EvidenceFromRecord, db: Session = Depends(get_db),
                 ctx: TenantContext = _write):
    case_service.add_evidence_record(db, ctx, case_id, **payload.model_dump())
    return case_service.case_detail(db, ctx, case_service.get_case(db, ctx, case_id))


@router.get("/cases/{case_id}/evidence/{evidence_id}", response_model=s.EvidenceOut)
def view_evidence(case_id: str, evidence_id: str, db: Session = Depends(get_db), ctx: TenantContext = _read):
    """Opening an evidence item adds an entry to the custody log."""
    return case_service.view_evidence(db, ctx, case_id, evidence_id)


@router.post("/cases/{case_id}/evidence/{evidence_id}/verify", response_model=s.EvidenceIntegrity,
             dependencies=[Depends(rate_limit("forensics_verify", 30, 600))])
def check_evidence(case_id: str, evidence_id: str, file: UploadFile = File(...), db: Session = Depends(get_db),
                   ctx: TenantContext = _read):
    case_service.get_case(db, ctx, case_id)
    return case_service.check_evidence(db, ctx, case_id, evidence_id, read_upload(file))


@router.post("/cases/{case_id}/evidence/{evidence_id}/transfer", response_model=s.CaseDetail,
             dependencies=_write_limit)
def transfer(case_id: str, evidence_id: str, payload: s.CustodyTransfer, db: Session = Depends(get_db),
             ctx: TenantContext = _write):
    case_service.transfer_evidence(db, ctx, case_id, evidence_id, payload.to_user_id, payload.reason)
    return case_service.case_detail(db, ctx, case_service.get_case(db, ctx, case_id))


@router.post("/cases/{case_id}/notes", response_model=s.CaseDetail, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def add_note(case_id: str, payload: s.NoteCreate, db: Session = Depends(get_db), ctx: TenantContext = _write):
    case_service.add_note(db, ctx, case_id, payload.content, payload.event_time)
    return case_service.case_detail(db, ctx, case_service.get_case(db, ctx, case_id))


@router.get("/cases/{case_id}/custody", response_model=s.CustodyPage)
def custody(case_id: str, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
            db: Session = Depends(get_db), ctx: TenantContext = _read):
    return case_service.custody_entries(db, case_service.get_case(db, ctx, case_id), limit, offset)


@router.get("/cases/{case_id}/custody/verify", response_model=s.CustodyVerification,
            dependencies=[Depends(rate_limit("forensics_log_verify", 60, 600))])
def verify_custody(case_id: str, db: Session = Depends(get_db), ctx: TenantContext = _read):
    # Locked, so an entry added meanwhile is not mistaken for tampering.
    return custody_log.verify(db, custody_log.lock_case(db, case_service.get_case(db, ctx, case_id)))


@router.get("/cases/{case_id}/report.pdf", dependencies=[Depends(rate_limit("forensics_report", 20, 600))])
def report(case_id: str, db: Session = Depends(get_db),
           ctx: TenantContext = Depends(require_perm(FORENSICS_READ, REPORTS_EXPORT))):
    case, pdf = case_service.export_report(db, ctx, case_id)
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="case-{case.number}-report.pdf"'})
