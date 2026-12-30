from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.permissions import SCANS_READ, SCANS_RUN
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.core.rate_limit import rate_limit
from app.db.session import get_db
from app.models.scan import Scan
from app.schemas.scanner import ScanListItem, ScanRequest, ScanResponse
from app.services.asset_analysis import host_is_covered
from app.services import plan_service, vuln_service
from app.services.asset_service import authorize_scan_target, record_scan_result
from app.services.audit_log import record_audit_log
from app.services.scanner_service import _validate_target_url, run_scan

router = APIRouter(prefix="/scanner", tags=["Website Scanner"])


@router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("scan_create", 10, 600))],
)
def create_scan(
    payload: ScanRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SCANS_RUN)),
):
    # Syntax/SSRF validation first, then the ownership gate (Phase 3.4).
    try:
        target = _validate_target_url(payload.target_url)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    asset = authorize_scan_target(db, ctx, target, payload.asset_id, payload.authorization_confirmed)
    plan_service.assert_can_scan(db, ctx.org_id)
    record_audit_log(
        db, ctx.user_id, "scan.started",
        details=f"{target} (asset {asset.identifier}; authorization confirmed by user)",
        organization_id=ctx.org_id,
    )

    def _allowed(host: str) -> bool:
        return host_is_covered(host, asset.hostname, asset.asset_type, asset.verification_method)

    scan = run_scan(db, ctx.user_id, target, organization_id=ctx.org_id, asset_id=asset.id, host_allowed=_allowed)
    record_scan_result(db, ctx, asset, scan)
    vuln_service.ingest_scan(db, scan, asset, ctx.user_id)
    db.refresh(scan)
    return scan


@router.get("/scans", response_model=list[ScanListItem])
def list_scans(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SCANS_READ)),
    limit: int = Query(100, ge=1, le=200),
):
    return (
        db.query(Scan)
        .filter(Scan.organization_id == ctx.org_id)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_READ))):
    return get_owned_or_404(db, Scan, scan_id, ctx, "Scan")


# --------------------------------------------------------------------------
# Phase 4.1: background scans, schedules, scan diff
# --------------------------------------------------------------------------

from app.models.job import Job  # noqa: E402
from app.models.scan import ScanStatus  # noqa: E402
from app.schemas.jobs import JobResponse, ScheduleCreate, ScheduleResponse, ScheduleUpdate  # noqa: E402
from app.schemas.scanner import ScanDiffItem, ScanDiffResponse  # noqa: E402
from app.services import job_runner, schedule_service  # noqa: E402


@router.post(
    "/jobs",
    response_model=JobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit("scan_create", 10, 600))],
)
def create_scan_job(
    payload: ScanRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SCANS_RUN)),
):
    """Queue a scan to run in the background; poll GET /jobs/{id} for progress.
    The same gate as POST /scans applies now and again when the job starts."""
    try:
        target = _validate_target_url(payload.target_url)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    asset = authorize_scan_target(db, ctx, target, payload.asset_id, payload.authorization_confirmed)
    plan_service.assert_can_scan(db, ctx.org_id)
    record_audit_log(
        db, ctx.user_id, "scan.started",
        details=f"{target} (asset {asset.identifier}; authorization confirmed by user; background job)",
        organization_id=ctx.org_id,
    )
    return job_runner.enqueue_scan(db, ctx, asset, target)


def _findings_by_check(scan: Scan) -> dict[str, ScanDiffItem]:
    out = {}
    for f in scan.findings:
        key = f.check_id or f"title:{f.title}"
        out[key] = ScanDiffItem(check_id=key, title=f.title, severity=f.severity)
    return out


@router.get("/scans/{scan_id}/diff", response_model=ScanDiffResponse)
def diff_scan(scan_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_READ))):
    """Compare a scan with the previous completed scan of the same asset and target."""
    scan = get_owned_or_404(db, Scan, scan_id, ctx, "Scan")
    previous = None
    if scan.status == ScanStatus.COMPLETED:
        q = db.query(Scan).filter(
            Scan.organization_id == ctx.org_id, Scan.target_url == scan.target_url,
            Scan.status == ScanStatus.COMPLETED, Scan.started_at < scan.started_at, Scan.id != scan.id,
        )
        if scan.asset_id:
            q = q.filter(Scan.asset_id == scan.asset_id)
        previous = q.order_by(Scan.started_at.desc()).first()
    now_f = _findings_by_check(scan)
    prev_f = _findings_by_check(previous) if previous else {}
    groups_now = set((scan.checks_run or "").split(",")) - {""}
    groups_prev = set((previous.checks_run or "").split(",")) - {""} if previous else set()
    not_compared = sorted(groups_now ^ groups_prev) if previous and groups_now and groups_prev else []

    def comparable(key: str) -> bool:
        return key.split(".", 1)[0] not in not_compared

    return ScanDiffResponse(
        scan_id=scan.id,
        previous_scan_id=previous.id if previous else None,
        previous_score=previous.security_score if previous else None,
        score=scan.security_score,
        new=[v for k, v in now_f.items() if k not in prev_f and comparable(k)] if previous else [],
        resolved=[v for k, v in prev_f.items() if k not in now_f and comparable(k)],
        unchanged=[v for k, v in now_f.items() if k in prev_f],
        not_compared=not_compared,
    )


@router.get("/schedules", response_model=list[ScheduleResponse])
def list_schedules(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_READ))):
    return schedule_service.list_schedules(db, ctx)


@router.post("/schedules", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("schedule_write", 30, 600))])
def create_schedule(payload: ScheduleCreate, db: Session = Depends(get_db),
                    ctx: TenantContext = Depends(require_perm(SCANS_RUN))):
    return schedule_service.create(db, ctx, payload.asset_id, payload.target_url, payload.frequency,
                                   payload.authorization_confirmed)


@router.patch("/schedules/{schedule_id}", response_model=ScheduleResponse,
              dependencies=[Depends(rate_limit("schedule_write", 30, 600))])
def update_schedule(schedule_id: str, payload: ScheduleUpdate, db: Session = Depends(get_db),
                    ctx: TenantContext = Depends(require_perm(SCANS_RUN))):
    return schedule_service.update(db, ctx, schedule_id, payload.model_dump(exclude_unset=True))


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: str, db: Session = Depends(get_db),
                    ctx: TenantContext = Depends(require_perm(SCANS_RUN))):
    schedule_service.delete(db, ctx, schedule_id)


jobs_router = APIRouter(prefix="/jobs", tags=["Background jobs"])


@jobs_router.get("", response_model=list[JobResponse])
def list_jobs(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_READ)),
              limit: int = Query(50, ge=1, le=200)):
    return (db.query(Job).filter(Job.organization_id == ctx.org_id).order_by(Job.created_at.desc()).limit(limit).all())


@jobs_router.get("/{job_id}", response_model=JobResponse)
def get_job(job_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_READ))):
    job_runner.recover(db, org_id=ctx.org_id)  # so nobody waits for a job whose server is gone
    return get_owned_or_404(db, Job, job_id, ctx, "Job")


@jobs_router.post("/{job_id}/cancel", response_model=JobResponse)
def cancel_job(job_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SCANS_RUN))):
    """Stop a queued or running job. A running scan ends before its next step (seconds, not immediately)."""
    job = get_owned_or_404(db, Job, job_id, ctx, "Job")
    if not job_runner.cancel(db, job):
        raise HTTPException(status.HTTP_409_CONFLICT, f"This job already ended ({job.status.value}).")
    record_audit_log(db, ctx.user_id, "scan.cancelled", details=f"job {job.id}", organization_id=ctx.org_id)
    db.refresh(job)
    return job
