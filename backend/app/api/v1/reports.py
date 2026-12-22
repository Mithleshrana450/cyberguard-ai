from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.permissions import REPORTS_EXPORT, REPORTS_READ
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.services.audit_log import record_audit_log
from app.services.csv_export import dicts_to_csv
from app.services.pdf_report import generate_security_report_pdf
from app.services.report_data import REPORT_TYPES, get_report_rows, get_summary

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("/summary")
def summary(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(REPORTS_READ))):
    return get_summary(db, ctx)


@router.get("/csv/{report_type}")
def export_csv(
    report_type: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(REPORTS_EXPORT))
):
    if report_type not in REPORT_TYPES:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"Unknown report type. Must be one of: {', '.join(REPORT_TYPES)}"
        )

    rows = get_report_rows(db, ctx, report_type)
    record_audit_log(db, ctx.user_id, "report.exported", details=f"csv:{report_type}", organization_id=ctx.org_id)
    return Response(
        content=dicts_to_csv(rows),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="cyberguard_{report_type}.csv"'},
    )


@router.get("/pdf")
def export_pdf(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(REPORTS_EXPORT))):
    summary_data = get_summary(db, ctx)
    pdf_bytes = generate_security_report_pdf(summary_data, ctx.user.email)
    record_audit_log(db, ctx.user_id, "report.exported", details="pdf:summary", organization_id=ctx.org_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="cyberguard_security_report.pdf"'},
    )
