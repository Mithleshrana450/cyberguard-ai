"""
Teams inside an organization (Phase 3.3b).

Every lookup is scoped to ctx.org_id; a team, department or member of
another organization is reported as 404. All mutations are audit-logged.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext
from app.models.organization import Department, OrganizationMember, Team, TeamMember
from app.services import plan_service
from app.services.audit_log import record_audit_log


def _uuid_or_404(value, what: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{what} not found.")


def get_team_or_404(db: Session, ctx: TenantContext, team_id) -> Team:
    tid = _uuid_or_404(team_id, "Team")
    team = db.query(Team).filter(Team.id == tid, Team.organization_id == ctx.org_id).first()
    if team is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Team not found.")
    return team


def _department_or_400(db: Session, ctx: TenantContext, department_id) -> uuid.UUID:
    did = _uuid_or_404(department_id, "Department")
    if not db.query(Department.id).filter(Department.id == did, Department.organization_id == ctx.org_id).first():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Department does not belong to this organization.")
    return did


def _name_taken(db: Session, ctx: TenantContext, name: str, exclude_id=None) -> bool:
    q = db.query(Team.id).filter(Team.organization_id == ctx.org_id, func.lower(Team.name) == name.lower())
    if exclude_id is not None:
        q = q.filter(Team.id != exclude_id)
    return q.first() is not None


def member_ids_by_team(db: Session, team_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[uuid.UUID]]:
    out: dict[uuid.UUID, list[uuid.UUID]] = {t: [] for t in team_ids}
    if team_ids:
        for tm in db.query(TeamMember).filter(TeamMember.team_id.in_(team_ids)).all():
            out[tm.team_id].append(tm.member_id)
    return out


def list_teams(db: Session, ctx: TenantContext) -> list[Team]:
    return db.query(Team).filter(Team.organization_id == ctx.org_id).order_by(Team.name).all()


def create_team(db: Session, ctx: TenantContext, name: str, description: str = "", department_id=None) -> Team:
    name = name.strip()
    if _name_taken(db, ctx, name):
        raise HTTPException(status.HTTP_409_CONFLICT, "A team with this name already exists.")
    plan_service.assert_can_add_team(db, ctx.org_id)
    team = Team(
        organization_id=ctx.org_id,
        name=name,
        description=description or "",
        department_id=_department_or_400(db, ctx, department_id) if department_id else None,
    )
    db.add(team)
    record_audit_log(db, actor_id=ctx.user_id, action="team.created", details=name,
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(team)
    return team


def update_team(db: Session, ctx: TenantContext, team_id, changes: dict) -> Team:
    team = get_team_or_404(db, ctx, team_id)
    if changes.get("name") is not None:
        name = changes["name"].strip()
        if _name_taken(db, ctx, name, exclude_id=team.id):
            raise HTTPException(status.HTTP_409_CONFLICT, "A team with this name already exists.")
        team.name = name
    if changes.get("description") is not None:
        team.description = changes["description"]
    if changes.get("clear_department"):
        team.department_id = None
    elif changes.get("department_id") is not None:
        team.department_id = _department_or_400(db, ctx, changes["department_id"])
    record_audit_log(db, actor_id=ctx.user_id, action="team.updated", details=team.name,
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(team)
    return team


def delete_team(db: Session, ctx: TenantContext, team_id) -> None:
    team = get_team_or_404(db, ctx, team_id)
    db.query(TeamMember).filter(TeamMember.team_id == team.id).delete(synchronize_session=False)
    record_audit_log(db, actor_id=ctx.user_id, action="team.deleted", details=team.name,
                     organization_id=ctx.org_id, commit=False)
    db.delete(team)
    db.commit()


def add_member(db: Session, ctx: TenantContext, team_id, member_id) -> Team:
    team = get_team_or_404(db, ctx, team_id)
    mid = _uuid_or_404(member_id, "Member")
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.id == mid, OrganizationMember.organization_id == ctx.org_id)
        .first()
    )
    if member is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found.")
    exists = db.query(TeamMember.id).filter(TeamMember.team_id == team.id, TeamMember.member_id == mid).first()
    if not exists:
        db.add(TeamMember(team_id=team.id, member_id=mid))
        record_audit_log(db, actor_id=ctx.user_id, action="team.member_added", target_user_id=member.user_id,
                         details=team.name, organization_id=ctx.org_id, commit=False)
        db.commit()
    return team


def remove_member(db: Session, ctx: TenantContext, team_id, member_id) -> None:
    team = get_team_or_404(db, ctx, team_id)
    mid = _uuid_or_404(member_id, "Member")
    tm = db.query(TeamMember).filter(TeamMember.team_id == team.id, TeamMember.member_id == mid).first()
    if tm is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This member is not in the team.")
    member = db.query(OrganizationMember).filter(OrganizationMember.id == mid).first()
    db.delete(tm)
    record_audit_log(db, actor_id=ctx.user_id, action="team.member_removed",
                     target_user_id=member.user_id if member else None, details=team.name,
                     organization_id=ctx.org_id, commit=False)
    db.commit()
