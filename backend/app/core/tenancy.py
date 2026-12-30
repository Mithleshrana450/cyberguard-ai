"""
Tenant context resolution and query scoping.

Rules (see docs/SYSTEM_ARCHITECTURE.md §B.1):
  1. The client MAY send `X-Organization-Id`. It is a *request*, not proof.
  2. Access is granted only if an ACTIVE OrganizationMember row exists for
     (current user, that organization). Otherwise -> 403.
  3. Without the header, the user's oldest active membership is used, so
     single-org clients work without changes.
  4. Platform super-admins (users.role == admin) may enter any organization;
     they act with OWNER permissions there and every such cross-org entry is
     flagged on the context (`via_platform_admin`) for audit logging.
  5. Every tenant-owned query goes through `scoped()` and every by-id fetch
     through `get_owned_or_404()`, which returns 404 for other tenants'
     records (no existence oracle).
  6. PostgreSQL enforces the same limit once more (tenant_barrier.py).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Query, Session

from app.core import tenant_barrier
from app.core.deps import get_current_user
from app.core.permissions import permissions_for
from app.db.session import get_db
from app.models.admin import AuditLog
from app.models.organization import MemberStatus, Organization, OrganizationMember, OrgRole
from app.models.user import User, UserRole
from app.services.audit_log import record_audit_log

ADMIN_ENTRY = "platform_admin.entered"


@dataclass(frozen=True)
class TenantContext:
    user: User
    organization: Organization
    role: OrgRole
    permissions: frozenset[str]
    member_id: uuid.UUID | None = None
    via_platform_admin: bool = False
    extra: dict = field(default_factory=dict, compare=False)

    @property
    def org_id(self) -> uuid.UUID:
        return self.organization.id

    @property
    def user_id(self) -> uuid.UUID:
        return self.user.id

    @property
    def is_platform_admin(self) -> bool:
        return self.user.role == UserRole.ADMIN

    def has(self, permission: str) -> bool:
        return permission in self.permissions


def _parse_org_id(raw: str | None) -> uuid.UUID | None:
    if raw is None or not raw.strip():
        return None
    try:
        return uuid.UUID(raw.strip())
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "X-Organization-Id must be a valid UUID.")


def resolve_tenant(db: Session, user: User, requested_org_id: uuid.UUID | None) -> TenantContext:
    member_q = db.query(OrganizationMember).filter(
        OrganizationMember.user_id == user.id, OrganizationMember.status == MemberStatus.ACTIVE
    )
    if requested_org_id is not None:
        member = member_q.filter(OrganizationMember.organization_id == requested_org_id).first()
    else:
        member = member_q.order_by(OrganizationMember.created_at.asc()).first()

    if member is not None:
        org = db.query(Organization).filter(Organization.id == member.organization_id).first()
        return TenantContext(
            user=user, organization=org, role=member.role, permissions=permissions_for(member.role), member_id=member.id
        )

    if requested_org_id is not None and user.role == UserRole.ADMIN:
        org = db.query(Organization).filter(Organization.id == requested_org_id).first()
        if org is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found.")
        return TenantContext(
            user=user,
            organization=org,
            role=OrgRole.OWNER,
            permissions=permissions_for(OrgRole.OWNER),
            via_platform_admin=True,
        )

    if requested_org_id is not None:
        # Same response whether the org exists or not.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You are not a member of this organization.")
    raise HTTPException(
        status.HTTP_403_FORBIDDEN,
        "Your account is not an active member of any organization. Ask an administrator for an invitation "
        "or create an organization.",
    )


def get_tenant_context(
    x_organization_id: str | None = Header(default=None, alias="X-Organization-Id"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TenantContext:
    ctx = resolve_tenant(db, current_user, _parse_org_id(x_organization_id))
    tenant_barrier.enter(db, ctx.org_id, ctx.user_id, platform_admin=ctx.is_platform_admin)
    if ctx.via_platform_admin:
        _record_admin_entry(db, ctx)
    return ctx


def _record_admin_entry(db: Session, ctx: TenantContext) -> None:
    """One line an hour in the organization's own audit log, also when the administrator only reads."""
    entered = db.query(AuditLog.id).filter(
        AuditLog.organization_id == ctx.org_id, AuditLog.actor_id == ctx.user_id, AuditLog.action == ADMIN_ENTRY,
        AuditLog.created_at > datetime.now(timezone.utc) - timedelta(hours=1)).first()
    if entered is None:
        record_audit_log(db, ctx.user_id, ADMIN_ENTRY, organization_id=ctx.org_id,
                         details="A platform administrator who is not a member opened this organization")


def require_perm(*permissions: str):
    """Dependency factory: resolves the tenant and requires ALL given permissions."""

    def _checker(ctx: TenantContext = Depends(get_tenant_context)) -> TenantContext:
        missing = [p for p in permissions if p not in ctx.permissions]
        if missing:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"Your role '{ctx.role.value}' lacks the required permission: {', '.join(missing)}.",
            )
        return ctx

    return _checker


def scoped(query: Query, model, ctx: TenantContext) -> Query:
    """Restrict a query on a tenant-owned model to the caller's organization."""
    return query.filter(model.organization_id == ctx.org_id)


def get_owned_or_404(db: Session, model, raw_id, ctx: TenantContext, label: str = "Record"):
    """Fetch a tenant-owned record by id; 404 if malformed, missing, or another tenant's."""
    try:
        obj_id = raw_id if isinstance(raw_id, uuid.UUID) else uuid.UUID(str(raw_id))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{label} not found.")
    obj = db.query(model).filter(model.id == obj_id, model.organization_id == ctx.org_id).first()
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{label} not found.")
    return obj
