"""
Organization (tenant) management API.

`/organizations` and `/organizations/invitations/accept` work on the current
user's own memberships. Everything under `/organizations/current` acts on
the organization resolved by TenantContext (X-Organization-Id validated
against membership) and is permission-gated.
"""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.deps import get_current_user
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_tenant_context, require_perm
from app.db.session import get_db
from app.models.admin import AuditLog
from app.models.user import User
from app.schemas.organization import (
    CurrentContextResponse,
    DepartmentCreate,
    DepartmentResponse,
    DepartmentUpdate,
    InvitationAccept,
    InvitationCreate,
    InvitationCreatedResponse,
    InvitationResponse,
    MemberResponse,
    MembershipSummary,
    MemberUpdate,
    OrgAuditLogResponse,
    OrganizationCreate,
    OrganizationResponse,
    OrganizationUpdate,
)
from app.services import organization_service as svc

router = APIRouter(prefix="/organizations", tags=["Organizations"])


def _member_out(member, user) -> MemberResponse:
    return MemberResponse(
        id=member.id,
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=member.role,
        status=member.status,
        department_id=member.department_id,
        joined_at=member.created_at,
    )


def _invitation_out(inv) -> InvitationResponse:
    return InvitationResponse(
        id=inv.id, email=inv.email, role=inv.role, status=svc.invitation_status(inv),
        expires_at=inv.expires_at, created_at=inv.created_at,
    )


# ---------------------------------------------------------------- my orgs ---

@router.get("", response_model=list[MembershipSummary])
def list_my_organizations(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return [
        MembershipSummary(
            organization=OrganizationResponse.model_validate(org),
            role=member.role,
            permissions=sorted(P.permissions_for(member.role)),
        )
        for org, member in svc.list_memberships(db, user)
    ]


@router.post(
    "",
    response_model=OrganizationResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("org_create", 10, 3600))],
)
def create_organization(
    payload: OrganizationCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)
):
    return svc.create_organization(db, user, payload.name, payload.industry)


@router.post(
    "/invitations/accept",
    response_model=MembershipSummary,
    dependencies=[Depends(rate_limit("invite_accept", 20, 900))],
)
def accept_invitation(payload: InvitationAccept, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    member = svc.accept_invitation(db, user, payload.token)
    return MembershipSummary(
        organization=OrganizationResponse.model_validate(member.organization),
        role=member.role,
        permissions=sorted(P.permissions_for(member.role)),
    )


# ------------------------------------------------------- current org -------

@router.get("/current", response_model=CurrentContextResponse)
def get_current_org(ctx: TenantContext = Depends(get_tenant_context)):
    return CurrentContextResponse(
        organization=OrganizationResponse.model_validate(ctx.organization),
        role=ctx.role,
        permissions=sorted(ctx.permissions),
        via_platform_admin=ctx.via_platform_admin,
    )


@router.patch("/current", response_model=OrganizationResponse)
def update_current_org(
    payload: OrganizationUpdate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(P.ORG_MANAGE)),
):
    return svc.update_organization(db, ctx, payload.model_dump(exclude_unset=True))


@router.post("/current/leave", status_code=status.HTTP_204_NO_CONTENT)
def leave_current_org(db: Session = Depends(get_db), ctx: TenantContext = Depends(get_tenant_context)):
    if ctx.member_id is None:  # platform admin visiting without membership
        return
    svc.remove_member(db, ctx, ctx.member_id)


# ---------------------------------------------------------------- members ---

@router.get("/current/members", response_model=list[MemberResponse])
def list_members(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(P.MEMBERS_READ))):
    return [_member_out(m, u) for m, u in svc.list_members(db, ctx)]


@router.patch("/current/members/{member_id}", response_model=MemberResponse)
def update_member(
    member_id: str,
    payload: MemberUpdate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE)),
):
    member = svc.update_member(
        db, ctx, member_id, payload.role, payload.status, payload.department_id, payload.clear_department
    )
    user = db.query(User).filter(User.id == member.user_id).first()
    return _member_out(member, user)


@router.delete("/current/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    member_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE))
):
    svc.remove_member(db, ctx, member_id)


# ------------------------------------------------------------ departments ---

@router.get("/current/departments", response_model=list[DepartmentResponse])
def list_departments(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(P.MEMBERS_READ))):
    return svc.list_departments(db, ctx)


@router.post("/current/departments", response_model=DepartmentResponse, status_code=status.HTTP_201_CREATED)
def create_department(
    payload: DepartmentCreate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE)),
):
    return svc.create_department(db, ctx, payload.name, payload.description)


@router.patch("/current/departments/{department_id}", response_model=DepartmentResponse)
def update_department(
    department_id: str,
    payload: DepartmentUpdate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE)),
):
    return svc.update_department(db, ctx, department_id, payload.name, payload.description)


@router.delete("/current/departments/{department_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_department(
    department_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE))
):
    svc.delete_department(db, ctx, department_id)


# ------------------------------------------------------------ invitations ---

@router.get("/current/invitations", response_model=list[InvitationResponse])
def list_invitations(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE))):
    return [_invitation_out(i) for i in svc.list_invitations(db, ctx)]


@router.post(
    "/current/invitations",
    response_model=InvitationCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("invite_create", 30, 3600))],
)
def create_invitation(
    payload: InvitationCreate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE)),
):
    inv, url, sent = svc.create_invitation(db, ctx, payload.email, payload.role)
    return InvitationCreatedResponse(**_invitation_out(inv).model_dump(), invite_url=url, email_sent=sent)


@router.delete("/current/invitations/{invitation_id}", response_model=InvitationResponse)
def revoke_invitation(
    invitation_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(P.MEMBERS_MANAGE))
):
    return _invitation_out(svc.revoke_invitation(db, ctx, invitation_id))


# -------------------------------------------------------------- audit log ---

@router.get("/current/audit-logs", response_model=list[OrgAuditLogResponse])
def list_org_audit_logs(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(P.AUDIT_READ)),
    limit: int = Query(100, ge=1, le=500),
):
    return (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == ctx.org_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
