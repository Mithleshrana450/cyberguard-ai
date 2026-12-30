"""
Internal maintenance endpoint (Phase 4.1).

POST /api/v1/internal/cron/tick runs scheduled scans, the daily CISA KEV
sync and job housekeeping (app/services/maintenance.py). The API does the same
by itself while it is awake; this call, from an external scheduler (e.g.
.github/workflows/cron-tick.yml), also wakes a sleeping free-tier Render
instance. It answers {"busy": true} while another run is going on.
Authenticated by the shared CRON_SECRET in the X-Cron-Secret header; disabled
(404) when unset.
"""

import hmac

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rate_limit import rate_limit
from app.db.session import get_db
from app.services import maintenance

router = APIRouter(prefix="/internal", tags=["Internal"], include_in_schema=False)


@router.post("/cron/tick", dependencies=[Depends(rate_limit("cron_tick", 30, 600))])
def cron_tick(response: Response, db: Session = Depends(get_db), x_cron_secret: str = Header(default="")):
    secret = settings.CRON_SECRET
    if not secret:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    if len(secret) < 24:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "CRON_SECRET is too short (min 24 characters).")
    if not hmac.compare_digest(x_cron_secret.encode(), secret.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid cron secret.")
    result = maintenance.run_tick(db)
    if result.get("failed"):
        response.status_code = status.HTTP_500_INTERNAL_SERVER_ERROR  # so that the caller reports it
    return result
