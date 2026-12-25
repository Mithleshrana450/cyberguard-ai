import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.deps import require_role
from app.db.session import get_db
from app.models.admin import PlatformSetting
from app.models.two_factor import TwoFactor
from app.models.user import User, UserRole
from app.schemas.admin import (
    AdminUserResponse,
    AuditLogResponse,
    SettingResponse,
    SettingUpdateRequest,
    UserUpdateRequest,
)
from app.models.organization import MemberStatus, Organization, OrganizationMember
from app.schemas.organization import AdminOrganizationResponse, PlanAssign
from app.services import two_factor
from app.services.admin_service import list_audit_logs, list_users, update_user
from app.services.audit_log import record_audit_log
from app.services.platform_settings import set_setting

router = APIRouter(prefix="/admin", tags=["Admin Panel"])

_ADMIN_ONLY = require_role(UserRole.ADMIN)


@router.get("/users", response_model=list[AdminUserResponse])
def get_users(db: Session = Depends(get_db), current_user: User = Depends(_ADMIN_ONLY)):
    on = {i for (i,) in db.query(TwoFactor.user_id).filter(TwoFactor.enabled_at.is_not(None))}
    return [AdminUserResponse.model_validate(u).model_copy(update={"two_factor": u.id in on}) for u in list_users(db)]


@router.post("/users/{user_id}/two-factor/reset", status_code=status.HTTP_204_NO_CONTENT)
def reset_two_factor(user_id: uuid.UUID, background: BackgroundTasks, db: Session = Depends(get_db),
                     current_user: User = Depends(_ADMIN_ONLY)):
    """For someone who lost the phone and the backup codes. Check who is asking before using this."""
    target = two_factor.reset_by_admin(db, current_user, user_id)
    background.add_task(two_factor.tell_owner, target.email, "An administrator turned off two-factor sign-in for your account")


@router.patch("/users/{user_id}", response_model=AdminUserResponse)
def patch_user(
    user_id: str,
    payload: UserUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(_ADMIN_ONLY),
):
    try:
        target_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")

    user = update_user(db, current_user.id, target_uuid, payload.role, payload.is_active)
    return AdminUserResponse.model_validate(user).model_copy(update={"two_factor": two_factor.is_enabled(db, user.id)})


@router.get("/audit-logs", response_model=list[AuditLogResponse])
def get_audit_logs(db: Session = Depends(get_db), current_user: User = Depends(_ADMIN_ONLY)):
    return list_audit_logs(db)


@router.get("/settings", response_model=list[SettingResponse])
def get_settings(db: Session = Depends(get_db), current_user: User = Depends(_ADMIN_ONLY)):
    return db.query(PlatformSetting).order_by(PlatformSetting.key).all()


@router.patch("/settings/{key}", response_model=SettingResponse)
def patch_setting(
    key: str,
    payload: SettingUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(_ADMIN_ONLY),
):
    updated = set_setting(db, key, payload.value)
    record_audit_log(
        db, actor_id=current_user.id, action="setting.updated", details=f"{key} = {payload.value}"
    )
    return updated


# ----------------------------------------------- plans (Phase 3.3b) --------

def _admin_org_out(db: Session, org: Organization) -> AdminOrganizationResponse:
    members = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.organization_id == org.id, OrganizationMember.status == MemberStatus.ACTIVE)
        .count()
    )
    return AdminOrganizationResponse(id=org.id, name=org.name, slug=org.slug, plan=org.plan, members=members,
                                     created_at=org.created_at)


@router.get("/organizations", response_model=list[AdminOrganizationResponse])
def list_organizations(db: Session = Depends(get_db), current_user: User = Depends(_ADMIN_ONLY)):
    orgs = db.query(Organization).order_by(Organization.created_at.desc()).limit(500).all()
    return [_admin_org_out(db, o) for o in orgs]


@router.put("/organizations/{org_id}/plan", response_model=AdminOrganizationResponse)
def assign_plan(
    org_id: uuid.UUID,
    payload: PlanAssign,
    db: Session = Depends(get_db),
    current_user: User = Depends(_ADMIN_ONLY),
):
    """Platform super-admin only. No payment integration: plans are assigned manually."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found.")
    old = org.plan
    org.plan = payload.plan
    record_audit_log(db, current_user.id, "org.plan_changed", details=f"{old} -> {payload.plan}",
                     organization_id=org.id, commit=False)
    record_audit_log(db, current_user.id, "org.plan_changed", details=f"{org.name}: {old} -> {payload.plan}",
                     commit=False)
    db.commit()
    db.refresh(org)
    return _admin_org_out(db, org)
