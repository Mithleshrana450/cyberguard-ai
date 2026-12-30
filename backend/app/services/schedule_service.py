"""
Scheduled scans (Phase 4.1).

A schedule is created with the same gate as a manual scan (verified asset,
host covered, explicit authorization confirmation, plan limit) and the
confirmation is audit-logged. Each run re-checks authorization in the job
(see job_runner._run_scan_job); a run that is no longer authorized disables
the schedule and records why.

Schedules are executed by `run_due`, called by the regular maintenance (app/services/maintenance.py).
next_run_at advances from the time of the run, so a sleeping server never
fires a backlog of missed runs at once.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.asset import Asset
from app.models.job import ScanSchedule, ScheduleFrequency
from app.services import plan_service
from app.services.audit_log import record_audit_log

INTERVALS = {
    ScheduleFrequency.DAILY: timedelta(days=1),
    ScheduleFrequency.WEEKLY: timedelta(days=7),
    ScheduleFrequency.MONTHLY: timedelta(days=30),
}
MAX_DUE_PER_TICK = 50


def _now() -> datetime:
    return datetime.now(timezone.utc)


def list_schedules(db: Session, ctx: TenantContext) -> list[ScanSchedule]:
    return (
        db.query(ScanSchedule)
        .filter(ScanSchedule.organization_id == ctx.org_id)
        .order_by(ScanSchedule.created_at.desc())
        .all()
    )


def create(db: Session, ctx: TenantContext, asset_id, target_url: str, frequency: ScheduleFrequency,
           authorization_confirmed: bool) -> ScanSchedule:
    from app.services.asset_service import authorize_scan_target
    from app.services.scanner_service import _validate_target_url

    try:
        target = _validate_target_url(target_url)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    asset = authorize_scan_target(db, ctx, target, asset_id, authorization_confirmed)
    duplicate = db.query(ScanSchedule).filter(
        ScanSchedule.organization_id == ctx.org_id, ScanSchedule.asset_id == asset.id,
        ScanSchedule.target_url == target,
    ).first()
    if duplicate:
        raise HTTPException(status.HTTP_409_CONFLICT, "A schedule for this target already exists. Edit it instead.")
    plan_service.assert_can_add_schedule(db, ctx.org_id)
    schedule = ScanSchedule(
        organization_id=ctx.org_id, asset_id=asset.id, target_url=target, frequency=frequency, enabled=True,
        next_run_at=_now() + INTERVALS[frequency], created_by=ctx.user_id,
    )
    db.add(schedule)
    record_audit_log(db, ctx.user_id, "scan_schedule.created",
                     details=f"{target} {frequency.value} (asset {asset.identifier}; authorization confirmed by user)",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(schedule)
    return schedule


def update(db: Session, ctx: TenantContext, schedule_id, changes: dict) -> ScanSchedule:
    schedule = get_owned_or_404(db, ScanSchedule, schedule_id, ctx, "Schedule")
    notes = []
    if changes.get("frequency") is not None:
        freq = ScheduleFrequency(changes["frequency"])
        if freq != schedule.frequency:
            schedule.frequency = freq
            schedule.next_run_at = _now() + INTERVALS[freq]
            notes.append(f"frequency={freq.value}")
    if changes.get("enabled") is not None and bool(changes["enabled"]) != schedule.enabled:
        if changes["enabled"]:
            # Re-enabling is a new authorization decision: re-run the gate.
            from app.services.asset_service import authorize_scan_target

            if not changes.get("authorization_confirmed"):
                raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                    "Confirm that you are authorized to scan this asset to re-enable the schedule.")
            authorize_scan_target(db, ctx, schedule.target_url, schedule.asset_id, True)
            schedule.created_by = ctx.user_id
            schedule.last_error = None
            schedule.next_run_at = _now() + INTERVALS[schedule.frequency]
        schedule.enabled = bool(changes["enabled"])
        notes.append(f"enabled={schedule.enabled}")
    if notes:
        record_audit_log(db, ctx.user_id, "scan_schedule.updated", details=f"{schedule.target_url} {' '.join(notes)}",
                         organization_id=ctx.org_id, commit=False)
        db.commit()
        db.refresh(schedule)
    return schedule


def delete(db: Session, ctx: TenantContext, schedule_id) -> None:
    schedule = get_owned_or_404(db, ScanSchedule, schedule_id, ctx, "Schedule")
    record_audit_log(db, ctx.user_id, "scan_schedule.deleted", details=schedule.target_url,
                     organization_id=ctx.org_id, commit=False)
    db.delete(schedule)
    db.commit()


def run_due(db: Session) -> dict:
    """Enqueue a scan job for every due, enabled schedule (all organizations)."""
    from app.models.organization import Organization
    from app.services import job_runner

    now = _now()
    due = [i for (i,) in (
        db.query(ScanSchedule.id)
        .filter(ScanSchedule.enabled.is_(True), ScanSchedule.next_run_at <= now)
        .order_by(ScanSchedule.next_run_at.asc())
        .limit(MAX_DUE_PER_TICK)
    )]
    started = skipped = 0
    for schedule_id in due:
        # Locked, and checked again, so that two runs at the same time cannot both start it.
        schedule = db.query(ScanSchedule).filter(
            ScanSchedule.id == schedule_id, ScanSchedule.enabled.is_(True), ScanSchedule.next_run_at <= now,
        ).populate_existing().with_for_update(skip_locked=True).first()
        if schedule is None:
            db.rollback()
            continue
        schedule.last_run_at = now
        schedule.next_run_at = now + INTERVALS[schedule.frequency]
        db.commit()
        org = db.query(Organization).filter(Organization.id == schedule.organization_id).first()
        asset = db.query(Asset).filter(Asset.id == schedule.asset_id,
                                       Asset.organization_id == schedule.organization_id).first()
        if org is None or asset is None:
            schedule.enabled = False
            schedule.last_error = "Asset no longer exists."
            if org is not None:
                job_runner.notify_schedule_failed(db, schedule)
            db.commit()
            skipped += 1
            continue
        try:
            job = job_runner.enqueue(
                db, org_id=org.id, kind=job_runner.JobKind.SCAN,
                payload={"asset_id": str(asset.id), "target_url": schedule.target_url},
                created_by=schedule.created_by, schedule_id=schedule.id,
                message=f"Scheduled scan of {schedule.target_url}"[:255],
            )
        except HTTPException as exc:
            schedule.last_error = str(exc.detail)[:500]
            job_runner.notify_schedule_failed(db, schedule)
            db.commit()
            skipped += 1
            continue
        schedule.last_job_id = job.id
        record_audit_log(db, schedule.created_by, "scan.scheduled_started",
                         details=f"{schedule.target_url} (schedule {schedule.id})",
                         organization_id=org.id, commit=False)
        db.commit()
        started += 1
    return {"due": len(due), "started": started, "skipped": skipped}
