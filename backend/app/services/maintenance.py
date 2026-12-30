"""
Regular maintenance: due scheduled scans, the daily CISA KEV sync, offline devices, overdue incidents, clean-up.

Two things call `run_tick`: the scheduler in this module, while the API is awake, and POST /internal/cron/tick from
outside, which also wakes a sleeping instance. A lock lets only one run at a time, also between servers.
"""

from __future__ import annotations

import logging
import threading
from contextlib import contextmanager

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import SessionLocal
from app.services import (alert_channels, endpoint_service, incident_service, job_runner, kev_service, network_monitor_service,
                          network_telemetry_service, notifications, schedule_service, siem_pipeline)

logger = logging.getLogger(__name__)

# Overridden in tests (shared in-memory engine).
session_factory = SessionLocal
FIRST_RUN_AFTER = 60  # seconds after the start, so that starting up stays quick
LOCK_ID = 4_720_250_115  # any number that nothing else in this database uses
_running = threading.Lock()


@contextmanager
def _only_one(db: Session):
    """True when no other run is going on, in this process or on another server."""
    if not _running.acquire(blocking=False):
        yield False
        return
    try:
        bind = db.get_bind()
        if bind.dialect.name != "postgresql":
            yield True
            return
        # Held by a transaction of its own, because the work commits many times. The database releases it when the
        # connection ends, so a crashed server cannot block the others.
        with bind.engine.connect() as connection, connection.begin():
            yield bool(connection.execute(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": LOCK_ID}).scalar())
    finally:
        _running.release()


def _sync_kev(db: Session):
    try:
        return kev_service.sync_if_due(db) or "fresh"
    except kev_service.KevSyncError as exc:  # the feed is down: try again next time
        logger.warning("KEV sync failed: %s", exc)
        return f"error: {exc}"


def _steps():
    return (
        ("recovered", job_runner.recover),
        ("schedules", schedule_service.run_due),
        ("kev", _sync_kev),
        ("purged_jobs", job_runner.purge_finished),
        ("purged_siem_events", siem_pipeline.purge_expired),
        ("offline_endpoints", endpoint_service.check_offline),
        ("stale_discovery", network_monitor_service.fail_stale_discovery),
        ("purged_network_results", network_monitor_service.purge_expired),
        ("purged_flow_records", network_telemetry_service.purge_expired),
        ("overdue_incidents", incident_service.notify_overdue),
        ("purged_notifications", notifications.purge),
        ("purged_channel_messages", alert_channels.purge),
    )


def run_tick(db: Session) -> dict:
    """Do everything that is due. A step that fails is logged and named in `failed`; the others still run."""
    with _only_one(db) as free:
        if not free:
            return {"busy": True}
        result: dict = {}
        failed = []
        for name, step in _steps():
            try:
                result[name] = step(db)
            except Exception:  # noqa: BLE001
                logger.exception("Maintenance step %s failed", name)
                db.rollback()
                failed.append(name)
        if failed:
            result["failed"] = failed
        notifications.kick()  # messages that wait for a retry or for the hourly limit
        return result


class Scheduler:
    """Calls run_tick shortly after the start and then every `minutes`, on a thread of its own."""

    def __init__(self, minutes: float, first_after: float = FIRST_RUN_AFTER):
        self._every, self._first = minutes * 60, first_after
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="cg-scheduler", daemon=True)

    def start(self) -> "Scheduler":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _loop(self) -> None:
        wait = self._first
        while not self._stop.wait(wait):
            wait = self._every
            try:
                db = session_factory()
                try:
                    run_tick(db)
                finally:
                    db.close()
            except Exception:  # noqa: BLE001 - e.g. the database is unreachable; the next run tries again
                logger.exception("Scheduled maintenance failed")


def start_scheduler() -> Scheduler | None:
    """None when it is switched off, and in tests, where jobs run inside the request."""
    if settings.SCHEDULER_INTERVAL_MINUTES <= 0 or settings.JOBS_INLINE:
        return None
    return Scheduler(max(1, settings.SCHEDULER_INTERVAL_MINUTES)).start()
