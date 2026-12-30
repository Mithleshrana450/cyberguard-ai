"""
Background job runner (Phase 4.1).

Jobs are rows in `jobs`; this module claims and executes them in a small
in-process thread pool. Design notes:

* Durable state: a job is claimed with an atomic UPDATE ... WHERE
  status='queued', so a job never runs twice even if dispatched twice.
* Fresh authorization at run time: a scan job re-checks that the asset is
  still active and verified, that its creator is still an active member
  allowed to run scans, and the plan limit - a schedule created months ago
  cannot outlive the permission it was created with.
* Restarts: Render may restart or sleep the instance. A running job reports
  every step (`heartbeat_at`); without one for STALE_AFTER its server is gone
  and the job is marked failed ("interrupted"). This is checked at startup,
  by the cron tick, and when someone looks at a job or starts one. Another
  instance's running jobs are left alone. Startup also dispatches `queued`
  jobs again.
* An end is final: `_finish` only ends a job that is still running, so a
  late worker cannot overwrite "cancelled" or "interrupted".
* Errors are stored as short messages; tracebacks go to the server log only.
"""

from __future__ import annotations

import json
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func, update
from sqlalchemy.orm import Session

from app.core import tenant_barrier
from app.core.config import settings
from app.core.permissions import ORG_MANAGE, SCANS_RUN, permissions_for
from app.core.tenancy import TenantContext
from app.db.session import SessionLocal
from app.models.asset import Asset, AssetType
from app.models.job import Job, JobKind, JobStatus, ScanSchedule
from app.models.organization import MemberStatus, Organization, OrganizationMember
from app.models.scan import ScanStatus
from app.models.user import User
from app.services.audit_log import record_audit_log

logger = logging.getLogger(__name__)

# Overridden in tests (shared in-memory engine).
session_factory = SessionLocal
_executor: ThreadPoolExecutor | None = None
STALE_AFTER = timedelta(minutes=5)  # each step of a scan is limited to well under this


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _pool() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=max(1, settings.JOB_WORKERS), thread_name_prefix="cg-job")
    return _executor


class JobStopped(Exception):
    """The job was cancelled, or given up, while it was running."""


class JobError(Exception):
    """Expected failure with a message safe to show the user."""


# --------------------------------------------------------------------------
# enqueue / dispatch
# --------------------------------------------------------------------------

def active_job_count(db: Session, org_id) -> int:
    return db.query(Job).filter(
        Job.organization_id == org_id, Job.status.in_((JobStatus.QUEUED, JobStatus.RUNNING))
    ).count()


def enqueue(db: Session, *, org_id, kind: JobKind, payload: dict, created_by=None, schedule_id=None,
            message: str = "Queued") -> Job:
    recover(db, org_id=org_id)
    if active_job_count(db, org_id) >= settings.MAX_ACTIVE_JOBS_PER_ORG:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"This organization already has {settings.MAX_ACTIVE_JOBS_PER_ORG} jobs queued or running. "
                            "Wait for them to finish.")
    job = Job(organization_id=org_id, kind=kind, payload=json.dumps(payload), created_by=created_by,
              schedule_id=schedule_id, status=JobStatus.QUEUED, message=message)
    db.add(job)
    db.commit()
    db.refresh(job)
    dispatch(job.id)
    db.refresh(job)
    return job


def dispatch(job_id) -> None:
    if settings.JOBS_INLINE:
        run_job(job_id)
    else:
        _pool().submit(run_job, job_id)


def run_job(job_id) -> None:
    db = session_factory()
    try:
        claimed = db.execute(
            update(Job)
            .where(Job.id == job_id, Job.status == JobStatus.QUEUED)
            .values(status=JobStatus.RUNNING, started_at=_now(), heartbeat_at=_now(),
                    attempts=Job.attempts + 1, message="Starting")
        )
        db.commit()
        if claimed.rowcount != 1:
            return
        job = db.query(Job).filter(Job.id == job_id).one()
        handler = HANDLERS.get(job.kind)
        try:
            if handler is None:
                raise JobError(f"Unknown job kind {job.kind}")
            handler(db, job)
            db.commit()
            ended = _finish(db, job_id, JobStatus.SUCCEEDED, progress=100)
        except JobStopped:
            return
        except JobError as exc:
            db.rollback()
            ended = _finish(db, job_id, JobStatus.FAILED, error=str(exc)[:1000], message="Failed")
        except Exception:  # noqa: BLE001 - never let a job crash the worker thread
            logger.exception("Job %s failed", job_id)
            db.rollback()
            ended = _finish(db, job_id, JobStatus.FAILED, message="Failed",
                            error="Internal error while running the job. The error was logged.")
        if ended:
            _after_job(db, db.query(Job).filter(Job.id == job_id).one())
    finally:
        db.close()


def _finish(db: Session, job_id, to: JobStatus, *, only_from=(JobStatus.RUNNING,), **values) -> bool:
    """End a job if it has not ended yet. False when something else ended it first. Commits."""
    ended = db.execute(update(Job).where(Job.id == job_id, Job.status.in_(only_from))
                       .values(status=to, finished_at=_now(), **values)
                       .execution_options(synchronize_session=False)).rowcount == 1
    db.commit()
    db.expire_all()
    return ended


def cancel(db: Session, job: Job) -> bool:
    """False when the job had already ended. A running worker notices at its next step."""
    return _finish(db, job.id, JobStatus.CANCELLED, only_from=(JobStatus.QUEUED, JobStatus.RUNNING),
                   message="Cancelled")


def _after_job(db: Session, job: Job) -> None:
    """Record the outcome on the schedule that started the job."""
    if not job.schedule_id:
        return
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == job.schedule_id).first()
    if schedule is None:
        return
    schedule.last_error = None if job.status == JobStatus.SUCCEEDED else (job.error or "Failed")[:500]
    if job.status == JobStatus.FAILED and job.error and job.error.startswith("Not authorized:"):
        schedule.enabled = False
        record_audit_log(db, None, "scan_schedule.disabled", details=f"{schedule.target_url} {job.error}"[:2000],
                         organization_id=schedule.organization_id, commit=False)
    if job.status == JobStatus.FAILED:
        notify_schedule_failed(db, schedule)
    db.commit()


def notify_schedule_failed(db: Session, schedule: ScanSchedule) -> None:
    """Tell the person who made the schedule, or the owners and admins when that person cannot run scans any more."""
    from app.services import alert_channels, notifications

    org_id = schedule.organization_id
    people = notifications.eligible(db, org_id, "scan_failed", only=[schedule.created_by]) or notifications.eligible(
        db, org_id, "scan_failed", also=ORG_MANAGE)
    notifications.notify(db, org_id, people, "scan_failed", f"Scheduled scan failed: {schedule.target_url}",
                         "A scheduled scan failed", group=str(schedule.id), target_id=schedule.id,
                         many="Scheduled scan failed {n} times")
    alert_channels.post(db, org_id, "scan_failed", "A scheduled scan failed", group=str(schedule.id),
                        target_id=schedule.id)


# --------------------------------------------------------------------------
# recovery / housekeeping
# --------------------------------------------------------------------------

def recover(db: Session, *, org_id=None, redispatch: bool = False) -> dict:
    """Fail running jobs whose server is gone. redispatch (at startup): also start `queued` jobs again."""
    q = db.query(Job.id).filter(Job.status == JobStatus.RUNNING,
                                func.coalesce(Job.heartbeat_at, Job.started_at) < _now() - STALE_AFTER)
    if org_id:
        q = q.filter(Job.organization_id == org_id)
    failed = 0
    for (job_id,) in q.all():
        if _finish(db, job_id, JobStatus.FAILED, message="Failed",
                   error="Interrupted (the server restarted or the job timed out). Run it again."):
            failed += 1
            _after_job(db, db.query(Job).filter(Job.id == job_id).one())
    queued = [i for (i,) in db.query(Job.id).filter(Job.status == JobStatus.QUEUED)] if redispatch else []
    for job_id in queued:
        dispatch(job_id)
    return {"failed": failed, "redispatched": len(queued)}


def purge_finished(db: Session, days: int | None = None) -> int:
    cutoff = _now() - timedelta(days=days or settings.JOB_RETENTION_DAYS)
    n = db.query(Job).filter(
        Job.status.in_((JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED)), Job.finished_at < cutoff
    ).delete(synchronize_session=False)
    db.commit()
    return n


# --------------------------------------------------------------------------
# handlers
# --------------------------------------------------------------------------

def _progress(db: Session, job: Job):
    from app.services.scanner_service import ScanCancelled

    def report(pct: int, msg: str) -> None:
        db.commit()
        db.refresh(job)
        if job.status != JobStatus.RUNNING:
            raise ScanCancelled()
        job.heartbeat_at = _now()
        job.progress = max(0, min(99, int(pct)))
        job.message = msg[:255]
        db.commit()
    return report


def _context_for(db: Session, job: Job) -> TenantContext:
    """Re-derive the creator's tenant context; fails if they lost access."""
    org = db.query(Organization).filter(Organization.id == job.organization_id).first()
    user = db.query(User).filter(User.id == job.created_by).first() if job.created_by else None
    member = None
    if org and user:
        member = db.query(OrganizationMember).filter(
            OrganizationMember.organization_id == org.id, OrganizationMember.user_id == user.id,
            OrganizationMember.status == MemberStatus.ACTIVE,
        ).first()
    if not (org and user and member and user.is_active):
        raise JobError("Not authorized: the person who started this scan is no longer an active member.")
    perms = permissions_for(member.role)
    if SCANS_RUN not in perms:
        raise JobError("Not authorized: the person who started this scan may no longer run scans.")
    tenant_barrier.enter(db, org.id, user.id)
    return TenantContext(user=user, organization=org, role=member.role, permissions=perms, member_id=member.id)


def _run_scan_job(db: Session, job: Job) -> None:
    from app.services import plan_service, vuln_service
    from app.services.asset_analysis import host_is_covered
    from app.services.asset_service import authorize_scan_target, record_scan_result
    from app.services.scanner_service import ScanCancelled, _validate_target_url, run_scan

    payload = json.loads(job.payload or "{}")
    ctx = _context_for(db, job)
    try:
        target = _validate_target_url(str(payload.get("target_url", "")))
    except ValueError as exc:
        raise JobError(f"Invalid target: {exc}")
    try:
        asset = authorize_scan_target(db, ctx, target, uuid.UUID(str(payload.get("asset_id"))), True)
    except HTTPException as exc:
        raise JobError(f"Not authorized: {exc.detail}")
    except ValueError:
        raise JobError("Not authorized: invalid asset.")
    try:
        plan_service.assert_can_scan(db, ctx.org_id)
    except HTTPException as exc:
        raise JobError(str(exc.detail))

    def _allowed(host: str) -> bool:
        return host_is_covered(host, asset.hostname, asset.asset_type, asset.verification_method)

    report = _progress(db, job)
    try:
        scan = run_scan(
            db, ctx.user_id, target, organization_id=ctx.org_id, asset_id=asset.id, host_allowed=_allowed,
            dns_domain=asset.hostname if asset.asset_type == AssetType.DOMAIN and asset.hostname else None,
            progress=report,
        )
    except ScanCancelled:
        raise JobStopped()
    job.scan_id = scan.id
    record_scan_result(db, ctx, asset, scan)
    if scan.status != ScanStatus.COMPLETED:
        db.commit()
        raise JobError(scan.error_message or "Scan failed.")
    try:
        report(95, "Updating vulnerabilities")
    except ScanCancelled:
        raise JobStopped()
    stats = vuln_service.ingest_scan(db, scan, asset, ctx.user_id)
    job.message = (f"Score {scan.security_score}. Vulnerabilities: {stats['new']} new, {stats['reopened']} reopened, "
                   f"{stats['still_open']} still open, {stats['verified']} verified fixed.")[:255]
    db.commit()


HANDLERS = {JobKind.SCAN: _run_scan_job}


def enqueue_scan(db: Session, ctx: TenantContext, asset: Asset, target_url: str, *, schedule_id=None,
                 created_by=None) -> Job:
    return enqueue(
        db, org_id=ctx.org_id, kind=JobKind.SCAN,
        payload={"asset_id": str(asset.id), "target_url": target_url},
        created_by=created_by or ctx.user_id, schedule_id=schedule_id,
        message=f"Queued scan of {target_url}"[:255],
    )
