"""
Internal maintenance endpoint (Phase 4.1).

POST /api/v1/internal/cron/tick runs scheduled scans, the daily CISA KEV
sync and job housekeeping. It is meant to be called every 15-30 minutes by
an external scheduler (e.g. .github/workflows/cron-tick.yml), which also
wakes a sleeping free-tier Render instance. Authenticated by the shared
CRON_SECRET in the X-Cron-Secret header; disabled (404) when unset.
"""

import hmac
import logging

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rate_limit import rate_limit
from app.db.session import get_db
from app.services import (alert_channels, endpoint_service, incident_service, job_runner, kev_service, network_monitor_service,
                          network_telemetry_service, notifications, schedule_service, siem_pipeline)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/internal", tags=["Internal"], include_in_schema=False)


@router.post("/cron/tick", dependencies=[Depends(rate_limit("cron_tick", 30, 600))])
def cron_tick(db: Session = Depends(get_db), x_cron_secret: str = Header(default="")):
    secret = settings.CRON_SECRET
    if not secret:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    if len(secret) < 24:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "CRON_SECRET is too short (min 24 characters).")
    if not hmac.compare_digest(x_cron_secret.encode(), secret.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid cron secret.")
    result = {"recovered": job_runner.recover(db, stale_only=True)}
    result["schedules"] = schedule_service.run_due(db)
    try:
        result["kev"] = kev_service.sync_if_due(db) or "fresh"
    except kev_service.KevSyncError as exc:
        logger.warning("KEV sync failed: %s", exc)
        result["kev"] = f"error: {exc}"
    result["purged_jobs"] = job_runner.purge_finished(db)
    result["purged_siem_events"] = siem_pipeline.purge_expired(db)
    result["offline_endpoints"] = endpoint_service.check_offline(db)
    result["stale_discovery"] = network_monitor_service.fail_stale_discovery(db)
    result["purged_network_results"] = network_monitor_service.purge_expired(db)
    result["purged_flow_records"] = network_telemetry_service.purge_expired(db)
    result["overdue_incidents"] = incident_service.notify_overdue(db)
    result["purged_notifications"] = notifications.purge(db)
    result["purged_channel_messages"] = alert_channels.purge(db)
    notifications.kick()  # messages that wait for a retry or for the hourly limit
    return result
