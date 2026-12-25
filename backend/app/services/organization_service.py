"""
Organization, membership, department and invitation business logic.

Invariants enforced here (and tested in tests/test_tenancy.py):
  * an organization always keeps at least one ACTIVE owner;
  * only owners can grant or revoke the owner role;
  * invitations are single-use, expire after 7 days, are bound to one email
    address, and can only be accepted by a VERIFIED user with that email;
  * every mutation writes a tenant-scoped audit record.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.permissions import ROLE_PERMISSIONS, can_assign_role
from app.core.tenancy import TenantContext
from app.models.organization import (
    Department,
    Invitation,
    MemberStatus,
    Organization,
    OrganizationMember,
    OrgRole,
    TeamMember,
)
from app.models.user import User
from app.services import plan_service
from app.services.audit_log import record_audit_log
from app.services.email_service import send_invitation_email

INVITATION_TTL_DAYS = 7
MAX_ORGS_PER_USER = 10


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "org").lower()).strip("-")
    return (slug or "org")[:60]


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# organizations
# --------------------------------------------------------------------------

def create_organization(
    db: Session, owner: User, name: str, industry: str | None = None, commit: bool = True
) -> Organization:
    owned = (
        db.query(func.count(OrganizationMember.id))
        .filter(OrganizationMember.user_id == owner.id, OrganizationMember.role == OrgRole.OWNER)
        .scalar()
    )
    if owned >= MAX_ORGS_PER_USER:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"You can own at most {MAX_ORGS_PER_USER} organizations.")

    org_id = uuid.uuid4()
    org = Organization(
        id=org_id,
        name=name.strip()[:255],
        slug=f"{_slugify(name)}-{org_id.hex[:6]}",
        industry=industry,
        created_by=owner.id,
    )
    db.add(org)
    db.flush()
    db.add(OrganizationMember(organization_id=org.id, user_id=owner.id, role=OrgRole.OWNER))
    record_audit_log(
        db, actor_id=owner.id, action="org.created", details=f"name={org.name}", organization_id=org.id, commit=False
    )
    if commit:
        db.commit()
        db.refresh(org)
    return org


def list_memberships(db: Session, user: User) -> list[tuple[Organization, OrganizationMember]]:
    return (
        db.query(Organization, OrganizationMember)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .filter(OrganizationMember.user_id == user.id, OrganizationMember.status == MemberStatus.ACTIVE)
        .order_by(OrganizationMember.created_at.asc())
        .all()
    )


def update_organization(db: Session, ctx: TenantContext, changes: dict) -> Organization:
    org = db.query(Organization).filter(Organization.id == ctx.org_id).first()
    applied = []
    two_person = changes.get("two_person_actions")
    if two_person is not None and two_person != org.two_person_actions:
        if ctx.role != OrgRole.OWNER:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an owner can change the two-person rule.")
        org.two_person_actions = two_person
        applied.append(f"two-person rule for response actions turned {'on' if two_person else 'off'}")
    ai = changes.get("ai_enabled")
    if ai is not None and ai != org.ai_enabled:
        if ctx.role != OrgRole.OWNER:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an owner can turn AI on or off.")
        org.ai_enabled = ai
        applied.append(f"AI turned {'on' if ai else 'off'}")
    for field in ("name", "industry", "company_size", "country", "website", "onboarding_completed",
                  "notify_min_severity"):
        if field in changes and changes[field] is not None and getattr(org, field) != changes[field]:
            setattr(org, field, changes[field])
            applied.append(field)
    if applied:
        record_audit_log(
            db, actor_id=ctx.user_id, action="org.updated", details=", ".join(applied),
            organization_id=ctx.org_id, commit=False,
        )
    db.commit()
    db.refresh(org)
    return org


# --------------------------------------------------------------------------
# members
# --------------------------------------------------------------------------

def list_members(db: Session, ctx: TenantContext):
    return (
        db.query(OrganizationMember, User)
        .join(User, User.id == OrganizationMember.user_id)
        .filter(OrganizationMember.organization_id == ctx.org_id)
        .order_by(OrganizationMember.created_at.asc())
        .all()
    )


def _get_member_or_404(db: Session, ctx: TenantContext, member_id) -> OrganizationMember:
    try:
        mid = uuid.UUID(str(member_id))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found.")
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.id == mid, OrganizationMember.organization_id == ctx.org_id)
        .first()
    )
    if member is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found.")
    return member


def _active_owner_count(db: Session, org_id) -> int:
    # Held until commit, so two owners cannot both leave at the same moment.
    db.query(Organization.id).filter(Organization.id == org_id).with_for_update().one()
    return (
        db.query(func.count(OrganizationMember.id))
        .filter(
            OrganizationMember.organization_id == org_id,
            OrganizationMember.role == OrgRole.OWNER,
            OrganizationMember.status == MemberStatus.ACTIVE,
        )
        .scalar()
    )


def _guard_owner_change(db: Session, ctx: TenantContext, member: OrganizationMember, removing_owner: bool) -> None:
    if member.role == OrgRole.OWNER or removing_owner:
        if ctx.role != OrgRole.OWNER:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an owner can change another owner's membership.")
        if member.role == OrgRole.OWNER and _active_owner_count(db, ctx.org_id) <= 1:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "An organization must keep at least one active owner. Promote another owner first.",
            )


def update_member(
    db: Session,
    ctx: TenantContext,
    member_id,
    role: OrgRole | None,
    status_: MemberStatus | None,
    department_id,
    clear_department: bool = False,
) -> OrganizationMember:
    member = _get_member_or_404(db, ctx, member_id)
    changes = []

    if role is not None and role != member.role:
        if not can_assign_role(ctx.role, role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Your role cannot assign the '{role.value}' role.")
        _guard_owner_change(db, ctx, member, removing_owner=member.role == OrgRole.OWNER)
        changes.append(f"role: {member.role.value} -> {role.value}")
        member.role = role

    if status_ is not None and status_ != member.status:
        if member.user_id == ctx.user_id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot suspend your own membership.")
        if status_ == MemberStatus.SUSPENDED:
            _guard_owner_change(db, ctx, member, removing_owner=member.role == OrgRole.OWNER)
        else:  # reactivating takes a seat again
            plan_service.assert_can_activate_member(db, ctx.org_id)
        changes.append(f"status: {member.status.value} -> {status_.value}")
        member.status = status_

    if clear_department:
        if member.department_id is not None:
            changes.append("department cleared")
        member.department_id = None
    elif department_id is not None:
        dept = _get_department_or_404(db, ctx, department_id)
        if member.department_id != dept.id:
            changes.append(f"department -> {dept.name}")
        member.department_id = dept.id

    if changes:
        record_audit_log(
            db, actor_id=ctx.user_id, action="member.updated", target_user_id=member.user_id,
            details="; ".join(changes), organization_id=ctx.org_id, commit=False,
        )
    db.commit()
    db.refresh(member)
    return member


def remove_member(db: Session, ctx: TenantContext, member_id) -> None:
    member = _get_member_or_404(db, ctx, member_id)
    if member.user_id == ctx.user_id and member.role == OrgRole.OWNER and _active_owner_count(db, ctx.org_id) <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The last owner cannot leave the organization.")
    if member.user_id != ctx.user_id:
        _guard_owner_change(db, ctx, member, removing_owner=member.role == OrgRole.OWNER)
    record_audit_log(
        db, actor_id=ctx.user_id, action="member.removed", target_user_id=member.user_id,
        details=f"role was {member.role.value}", organization_id=ctx.org_id, commit=False,
    )
    db.query(TeamMember).filter(TeamMember.member_id == member.id).delete(synchronize_session=False)
    db.delete(member)
    db.commit()


# --------------------------------------------------------------------------
# departments
# --------------------------------------------------------------------------

def _get_department_or_404(db: Session, ctx: TenantContext, department_id) -> Department:
    try:
        did = uuid.UUID(str(department_id))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Department not found.")
    dept = db.query(Department).filter(Department.id == did, Department.organization_id == ctx.org_id).first()
    if dept is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Department not found.")
    return dept


def list_departments(db: Session, ctx: TenantContext) -> list[Department]:
    return db.query(Department).filter(Department.organization_id == ctx.org_id).order_by(Department.name).all()


def create_department(db: Session, ctx: TenantContext, name: str, description: str = "") -> Department:
    name = name.strip()
    exists = (
        db.query(Department)
        .filter(Department.organization_id == ctx.org_id, func.lower(Department.name) == name.lower())
        .first()
    )
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "A department with this name already exists.")
    dept = Department(organization_id=ctx.org_id, name=name, description=description or "")
    db.add(dept)
    record_audit_log(
        db, actor_id=ctx.user_id, action="department.created", details=name, organization_id=ctx.org_id, commit=False
    )
    db.commit()
    db.refresh(dept)
    return dept


def update_department(db: Session, ctx: TenantContext, department_id, name: str | None, description: str | None):
    dept = _get_department_or_404(db, ctx, department_id)
    if name is not None:
        dept.name = name.strip()
    if description is not None:
        dept.description = description
    record_audit_log(
        db, actor_id=ctx.user_id, action="department.updated", details=dept.name,
        organization_id=ctx.org_id, commit=False,
    )
    db.commit()
    db.refresh(dept)
    return dept


def delete_department(db: Session, ctx: TenantContext, department_id) -> None:
    dept = _get_department_or_404(db, ctx, department_id)
    db.query(OrganizationMember).filter(OrganizationMember.department_id == dept.id).update(
        {"department_id": None}, synchronize_session=False
    )
    record_audit_log(
        db, actor_id=ctx.user_id, action="department.deleted", details=dept.name,
        organization_id=ctx.org_id, commit=False,
    )
    db.delete(dept)
    db.commit()


# --------------------------------------------------------------------------
# invitations
# --------------------------------------------------------------------------

def list_invitations(db: Session, ctx: TenantContext) -> list[Invitation]:
    return (
        db.query(Invitation)
        .filter(Invitation.organization_id == ctx.org_id)
        .order_by(Invitation.created_at.desc())
        .limit(200)
        .all()
    )


def invitation_status(inv: Invitation) -> str:
    if inv.accepted_at:
        return "accepted"
    if inv.revoked_at:
        return "revoked"
    if _aware(inv.expires_at) < _now():
        return "expired"
    return "pending"


def create_invitation(db: Session, ctx: TenantContext, email: str, role: OrgRole) -> tuple[Invitation, str, bool]:
    """Returns (invitation, invite_url, email_sent). The raw token exists only in invite_url."""
    email = email.strip().lower()
    if not can_assign_role(ctx.role, role):
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Your role cannot invite members as '{role.value}'.")

    existing_member = (
        db.query(OrganizationMember)
        .join(User, User.id == OrganizationMember.user_id)
        .filter(OrganizationMember.organization_id == ctx.org_id, func.lower(User.email) == email)
        .first()
    )
    if existing_member:
        raise HTTPException(status.HTTP_409_CONFLICT, "This person is already a member of the organization.")

    # A re-invite replaces the address's pending invitation, so it does not take an extra seat.
    has_pending = (
        db.query(Invitation.id)
        .filter(
            Invitation.organization_id == ctx.org_id,
            func.lower(Invitation.email) == email,
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
            Invitation.expires_at > _now(),
        )
        .first()
    )
    if not has_pending:
        plan_service.assert_can_invite(db, ctx.org_id)

    # Supersede any pending invitation for the same address.
    db.query(Invitation).filter(
        Invitation.organization_id == ctx.org_id,
        func.lower(Invitation.email) == email,
        Invitation.accepted_at.is_(None),
        Invitation.revoked_at.is_(None),
    ).update({"revoked_at": _now()}, synchronize_session=False)

    token = secrets.token_urlsafe(32)
    inv = Invitation(
        organization_id=ctx.org_id,
        email=email,
        role=role,
        token_hash=_hash(token),
        invited_by=ctx.user_id,
        expires_at=_now() + timedelta(days=INVITATION_TTL_DAYS),
    )
    db.add(inv)
    record_audit_log(
        db, actor_id=ctx.user_id, action="invitation.created", details=f"{email} as {role.value}",
        organization_id=ctx.org_id, commit=False,
    )
    db.commit()
    db.refresh(inv)

    invite_url = f"{settings.FRONTEND_URL.rstrip('/')}/?invite={token}"
    sent = send_invitation_email(email, ctx.organization.name, ctx.user.full_name, role.value, invite_url)
    return inv, invite_url, sent


def revoke_invitation(db: Session, ctx: TenantContext, invitation_id) -> Invitation:
    try:
        iid = uuid.UUID(str(invitation_id))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Invitation not found.")
    inv = db.query(Invitation).filter(Invitation.id == iid, Invitation.organization_id == ctx.org_id).first()
    if inv is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Invitation not found.")
    if invitation_status(inv) != "pending":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Invitation is already {invitation_status(inv)}.")
    inv.revoked_at = _now()
    record_audit_log(
        db, actor_id=ctx.user_id, action="invitation.revoked", details=inv.email,
        organization_id=ctx.org_id, commit=False,
    )
    db.commit()
    db.refresh(inv)
    return inv


def accept_invitation(db: Session, user: User, token: str) -> OrganizationMember:
    inv = db.query(Invitation).filter(Invitation.token_hash == _hash(token.strip())).first()
    # One generic error for unknown / revoked / expired / used tokens.
    generic = HTTPException(status.HTTP_400_BAD_REQUEST, "This invitation is invalid or has expired.")
    if inv is None or invitation_status(inv) != "pending":
        raise generic
    if inv.email.lower() != user.email.lower():
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "This invitation was issued to a different email address."
        )
    if not user.is_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Verify your email address before accepting invitations.")

    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.organization_id == inv.organization_id, OrganizationMember.user_id == user.id)
        .first()
    )
    if member is None:
        plan_service.assert_can_activate_member(db, inv.organization_id)
        member = OrganizationMember(organization_id=inv.organization_id, user_id=user.id, role=inv.role)
        db.add(member)
    inv.accepted_at = _now()
    record_audit_log(
        db, actor_id=user.id, action="invitation.accepted", target_user_id=user.id,
        details=f"joined as {inv.role.value}", organization_id=inv.organization_id, commit=False,
    )
    db.commit()
    db.refresh(member)
    return member


# --------------------------------------------------------------------------
# onboarding (Phase 3.3b)
# --------------------------------------------------------------------------

def onboarding_status(db: Session, ctx: TenantContext) -> dict:
    """Each step is derived from real data, so it can never claim progress that did not happen."""
    from app.models.asset import Asset, VerificationStatus
    from app.models.scan import Scan

    org = ctx.organization
    org_id = ctx.org_id
    has = lambda q: q.first() is not None  # noqa: E731
    steps = {
        "profile": bool(org.industry and org.company_size and org.country),
        "department": has(db.query(Department.id).filter(Department.organization_id == org_id)),
        "asset": has(db.query(Asset.id).filter(Asset.organization_id == org_id)),
        "verified_asset": has(db.query(Asset.id).filter(
            Asset.organization_id == org_id, Asset.verification_status == VerificationStatus.VERIFIED)),
        "scan": has(db.query(Scan.id).filter(Scan.organization_id == org_id)),
        "team_invited": plan_service.count_active_members(db, org_id) > 1
        or plan_service.count_pending_invitations(db, org_id) > 0,
    }
    return {"completed": org.onboarding_completed, "steps": steps, "done": sum(steps.values()),
            "total": len(steps)}


def members_with(db: Session, org_id, permission: str):
    """Query of (User, role) for active members of the organization whose role holds the permission."""
    roles = [role for role, permissions in ROLE_PERMISSIONS.items() if permission in permissions]
    return db.query(User, OrganizationMember.role).join(
        OrganizationMember, OrganizationMember.user_id == User.id).filter(
        OrganizationMember.organization_id == org_id, OrganizationMember.status == MemberStatus.ACTIVE,
        OrganizationMember.role.in_(roles), User.is_active.is_(True))


def people(db: Session, ids) -> dict:
    """{user id: {user_id, name, email}} for the ids that are not None."""
    return {u.id: {"user_id": u.id, "name": u.full_name, "email": "account deleted" if u.deleted_at else u.email}
            for u in db.query(User).filter(User.id.in_({i for i in ids if i is not None}))}
