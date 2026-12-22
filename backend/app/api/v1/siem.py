"""
SIEM routes (organization-scoped).

Requires the `siem:read` permission in the caller's organization. See the
endpoint docstrings for how platform-level records are handled.
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.permissions import SIEM_READ
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.models.organization import OrganizationMember
from app.models.security_event import LoginEvent, SecurityAlert
from app.schemas.siem import LoginEventResponse, SecurityAlertResponse

router = APIRouter(prefix="/siem", tags=["Mini SIEM"])


@router.get("/alerts", response_model=list[SecurityAlertResponse])
def list_alerts(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    """Alerts belonging to this organization. Platform-level alerts (no
    organization, e.g. brute force against the CyberGuard login itself) are
    shown to platform administrators only."""
    cond = SecurityAlert.organization_id == ctx.org_id
    if ctx.is_platform_admin:
        cond = or_(cond, SecurityAlert.organization_id.is_(None))
    return db.query(SecurityAlert).filter(cond).order_by(SecurityAlert.created_at.desc()).limit(limit).all()


@router.get("/events", response_model=list[LoginEventResponse])
def list_login_events(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ)),
    limit: int = Query(100, ge=1, le=200),
):
    """Sign-in events for accounts that are members of this organization.
    Failed attempts against unknown emails carry no user and are platform-level."""
    member_ids = db.query(OrganizationMember.user_id).filter(OrganizationMember.organization_id == ctx.org_id)
    cond = LoginEvent.user_id.in_(member_ids)
    if ctx.is_platform_admin:
        cond = or_(cond, LoginEvent.user_id.is_(None))
    return db.query(LoginEvent).filter(cond).order_by(LoginEvent.created_at.desc()).limit(limit).all()
