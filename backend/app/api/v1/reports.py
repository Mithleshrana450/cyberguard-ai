import json
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.permissions import REPORTS_EXPORT, REPORTS_READ
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.services import security_report
from app.services.audit_log import record_audit_log
from app.services.csv_export import dicts_to_csv
from app.services.report_data import REPORT_TYPES, get_report_rows, get_summary
from app.services.security_report_pdf import build_pdf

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


_export = [Depends(rate_limit("report_export", 30, 600))]


class _Options:
    """What the report covers. `show`: what is open now, or what is new in the period."""

    def __init__(
        self,
        period: Literal["7d", "30d", "90d", "custom"] = "30d",
        first_day: date | None = None,
        last_day: date | None = None,
        severity: Literal["critical", "high", "medium", "low"] | None = None,
        show: Literal["open", "period"] = "open",
    ):
        self.period, self.severity, self.show = security_report.period_of(period, first_day, last_day), severity, show

    def build(self, db: Session, ctx: TenantContext, kind: str, limit: int) -> dict:
        if kind not in security_report.KINDS:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown report.")
        return security_report.build(db, ctx, kind, self.period, self.severity, self.show, limit)


def _file(db: Session, ctx: TenantContext, report: dict, file_format: str) -> Response:
    if file_format == "pdf":
        content, media = build_pdf(report), "application/pdf"
    elif file_format == "csv":
        content, media = security_report.csv_text(report), "text/csv"
    else:
        content, media = json.dumps(jsonable_encoder(report), ensure_ascii=False, indent=2), "application/json"
    record_audit_log(db, ctx.user_id, "report.exported", organization_id=ctx.org_id,
                     details=f"{file_format}:{report['kind']} {report['start']:%Y-%m-%d} to {report['end']:%Y-%m-%d}")
    return Response(content=content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{report["filename"]}.{file_format}"'})


@router.get("/kinds")
def kinds(ctx: TenantContext = Depends(require_perm(REPORTS_READ))):
    return security_report.kinds_for(ctx)


@router.get("/preview/{kind}", dependencies=[Depends(rate_limit("report_preview", 120, 600))])
def preview(kind: str, options: _Options = Depends(), db: Session = Depends(get_db),
            ctx: TenantContext = Depends(require_perm(REPORTS_READ))):
    return options.build(db, ctx, kind, security_report.PREVIEW_ROWS)


@router.get("/export/{kind}/{file_format}", dependencies=_export)
def export(kind: str, file_format: Literal["pdf", "csv", "json"], options: _Options = Depends(),
           db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(REPORTS_EXPORT))):
    limit = security_report.PDF_ROWS if file_format == "pdf" else security_report.FILE_ROWS
    return _file(db, ctx, options.build(db, ctx, kind, limit), file_format)


@router.get("/pdf", dependencies=_export)
def export_pdf(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(REPORTS_EXPORT))):
    """The executive summary of the last 30 days."""
    period = security_report.period_of("30d", None, None)
    return _file(db, ctx, security_report.build(db, ctx, "executive", period, None, "open",
                                                security_report.PDF_ROWS), "pdf")
