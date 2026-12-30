"""
Deleting your own account.

* Personal data goes: name, email, password, two-factor, sign-in records, sessions, AI chats, notifications.
* Shared records (incidents, custody log, activity log) need an author. The user row stays for them, emptied
  and marked `deleted_at`; it shows as "Deleted user" and nobody can sign in with it.
* An organization without any other member is deleted with everything in it.
* With other members, someone else must be an active owner first.
* The name and email are also removed from texts the app wrote into histories. Not from the custody log of
  forensic cases: its entries are chained by hashes, so a change would look like tampering.
"""

from __future__ import annotations

import re
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.base import Base
from app.models.admin import AuditLog
from app.models.assistant import ChatMessage
from app.models.forensics import ForensicCase
from app.models.incident import IncidentAction, IncidentEvent
from app.models.job import ScanSchedule
from app.models.notification import Notification, NotificationSetting
from app.models.organization import (
    Invitation, MemberStatus, Organization, OrganizationMember, OrgRole, TeamMember,
)
from app.models.refresh_token import RefreshToken
from app.models.security_event import LoginEvent, SecurityAlert
from app.models.two_factor import BackupCode, TwoFactor
from app.models.user import User, UserRole
from app.models.vulnerability import Vulnerability, VulnerabilityEvent
from app.services import two_factor
from app.services.audit_log import record_audit_log

DELETED_NAME = "Deleted user"


def _conflict(message: str) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, message)


def _plan(db: Session, user: User) -> dict:
    """What deleting this account does to each organization, and what stands in the way."""
    rows = (db.query(Organization, OrganizationMember)
            .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
            .filter(OrganizationMember.user_id == user.id).order_by(Organization.name, Organization.id).all())
    plan = {"deleted": [], "left": [], "blocked": []}
    for org, member in rows:
        others = db.query(OrganizationMember).filter(OrganizationMember.organization_id == org.id,
                                                     OrganizationMember.user_id != user.id)
        has_owner = others.join(User, User.id == OrganizationMember.user_id).filter(
            OrganizationMember.role == OrgRole.OWNER, OrganizationMember.status == MemberStatus.ACTIVE,
            User.is_active.is_(True)).first() is not None
        if others.first() is None:
            plan["deleted"].append(org)
        elif member.role == OrgRole.OWNER and not has_owner:
            plan["blocked"].append(org)
        else:
            plan["left"].append(org)
    plan["last_admin"] = user.role == UserRole.ADMIN and db.query(User.id).filter(
        User.role == UserRole.ADMIN, User.is_active.is_(True), User.is_verified.is_(True), User.id != user.id,
    ).first() is None
    return plan


def _case_count(db: Session, org_ids) -> int:
    return db.query(ForensicCase.id).filter(ForensicCase.organization_id.in_(org_ids)).count()


def preview(db: Session, user: User) -> dict:
    plan = _plan(db, user)
    return {
        "organizations_deleted": plan["deleted"], "organizations_left": plan["left"],
        "organizations_blocking": plan["blocked"], "last_platform_admin": plan["last_admin"],
        "two_factor": two_factor.is_enabled(db, user.id),
        "forensic_cases_deleted": _case_count(db, [org.id for org in plan["deleted"]]),
    }


def _refuse_if_blocked(plan: dict, confirmed_ids) -> None:
    if plan["last_admin"]:
        raise _conflict("You are the only platform administrator. Make someone else an administrator first.")
    if plan["blocked"]:
        names = ", ".join(org.name for org in plan["blocked"])
        raise _conflict(f"You are the only owner of: {names}. Make another member an owner first, or remove the "
                        "other members.")
    if {org.id for org in plan["deleted"]} != set(confirmed_ids):
        raise _conflict("Your organizations changed in the meantime. Reload the page and check the list again.")


@contextmanager
def _logs_unlocked(db: Session, setting: str, value: str):
    """The database refuses to change the audit log, custody log and case notes. There are two exceptions, each
    switched on here for this transaction (migrations x9e5a2c8d6f4 and b4d9f6c2e8a3):
    deleting_organization = its id, to delete its rows; removing_personal_data = on, to edit audit log details."""
    if db.get_bind().dialect.name == "postgresql":
        name = text("SELECT set_config(:name, :value, true)")
        db.execute(name, {"name": f"cyberguard.{setting}", "value": value})
        yield
        db.execute(name, {"name": f"cyberguard.{setting}", "value": ""})
    else:  # SQLite (development and tests) has no such setting: lift the triggers inside the transaction
        triggers = db.execute(text("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
                                   "AND (tbl_name LIKE 'forensic_%' OR tbl_name = 'audit_logs')")).all()
        for name, _ in triggers:
            db.execute(text(f'DROP TRIGGER "{name}"'))
        yield
        for _, sql in triggers:
            db.execute(text(sql))


def delete_organization(db: Session, org_id) -> None:
    """Everything that belongs to an organization, children first. New tables are included automatically."""
    scopes = {}  # table -> which of its rows belong to the organization
    tables = [t for t in Base.metadata.sorted_tables if t.name != "organizations"]
    for table in tables:
        if "organization_id" in table.c:
            scopes[table] = table.c.organization_id == org_id
        else:
            for fk in table.foreign_keys:
                parent = fk.column.table
                if parent in scopes:
                    scopes[table] = fk.parent.in_(select(fk.column).where(scopes[parent]))
                    break
    with _logs_unlocked(db, "deleting_organization", str(org_id)):
        for table in reversed(tables):
            if table in scopes:
                db.execute(delete(table).where(scopes[table]))
    db.execute(delete(Organization).where(Organization.id == org_id))


def _remove_from_texts(db: Session, user: User) -> None:
    email = user.email
    # Not inside a longer address: "a@x.com" must not match in "ta@x.com" or "a@x.com.au".
    address = r"(?<![\w.+%-])" + re.escape(email) + r"(?![\w-]|\.\w)"
    pattern = re.compile(rf"{re.escape(user.full_name)} <{re.escape(email)}>|{address}", re.IGNORECASE)
    for column in (AuditLog.details, IncidentEvent.details, IncidentAction.target, VulnerabilityEvent.note,
                   SecurityAlert.description):
        model = column.class_
        rows = db.query(model.id, column).filter(func.lower(column).contains(email.lower(), autoescape=True)).all()
        with _logs_unlocked(db, "removing_personal_data", "on"):
            for row_id, value in rows:
                db.query(model).filter(model.id == row_id).update(
                    {column: pattern.sub(DELETED_NAME, value)}, synchronize_session=False)
    # This history line ends with only the name.
    ending = f": {user.full_name}"
    for event in db.query(IncidentEvent).filter(
            IncidentEvent.action == "task_assigned", IncidentEvent.details.endswith(ending, autoescape=True),
            IncidentEvent.organization_id.in_(
                select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))):
        event.details = f"{event.details[:-len(ending)]}: {DELETED_NAME}"
    db.flush()


def delete_account(db: Session, redis_client, user: User, password: str, code: str, confirmed_ids) -> None:
    _refuse_if_blocked(_plan(db, user), confirmed_ids)
    two_factor.confirm_identity(db, redis_client, user, password, code)

    # Hold the organizations, so nobody joins or leaves while we decide, then look again.
    org_ids = [i for (i,) in db.query(OrganizationMember.organization_id)
               .filter(OrganizationMember.user_id == user.id)]
    db.query(Organization.id).filter(Organization.id.in_(org_ids)).order_by(Organization.id).with_for_update().all()
    if user.role == UserRole.ADMIN:  # two last administrators must not delete themselves at the same time
        db.query(User.id).filter(User.role == UserRole.ADMIN).order_by(User.id).with_for_update().all()
    db.expire_all()
    if db.query(User).filter(User.id == user.id).with_for_update().populate_existing().one().deleted_at is not None:
        raise _conflict("This account is already deleted.")
    plan = _plan(db, user)
    _refuse_if_blocked(plan, confirmed_ids)

    for org in plan["left"]:
        record_audit_log(db, user.id, "member.deleted_account", target_user_id=user.id, organization_id=org.id,
                         details="left by deleting the account", commit=False)
    _remove_from_texts(db, user)
    deleted_ids = [org.id for org in plan["deleted"]]
    cases = _case_count(db, deleted_ids)
    for org_id in deleted_ids:
        delete_organization(db, org_id)

    members = select(OrganizationMember.id).where(OrganizationMember.user_id == user.id)
    db.query(Vulnerability).filter(Vulnerability.assignee_member_id.in_(members)).update(
        {"assignee_member_id": None}, synchronize_session=False)
    db.query(TeamMember).filter(TeamMember.member_id.in_(members)).delete(synchronize_session=False)
    db.query(ScanSchedule).filter(ScanSchedule.created_by == user.id, ScanSchedule.enabled.is_(True)).update({
        "enabled": False,
        "last_error": "The person who set this up deleted their account. Turn it on again to take it over.",
    }, synchronize_session=False)
    for model in (OrganizationMember, ChatMessage, Notification, NotificationSetting, RefreshToken, BackupCode,
                  TwoFactor):
        db.query(model).filter(model.user_id == user.id).delete(synchronize_session=False)
    address = user.email.lower()
    db.query(LoginEvent).filter((LoginEvent.user_id == user.id) | (func.lower(LoginEvent.email_attempted) == address)
                                ).delete(synchronize_session=False)
    db.query(Invitation).filter(func.lower(Invitation.email) == address).delete(synchronize_session=False)

    record_audit_log(db, user.id, "account.deleted", target_user_id=user.id,
                     details=f"{len(deleted_ids)} organization(s) deleted, with {cases} forensic case(s)", commit=False)
    # ".invalid" is reserved: no such address exists and nobody can register it.
    user.email = f"deleted-{user.id.hex}@deleted.invalid"
    user.full_name = DELETED_NAME
    user.hashed_password = hash_password(secrets.token_urlsafe(32))
    user.role = UserRole.VIEWER
    user.is_active = user.is_verified = False
    user.verification_code = user.verification_expires_at = None
    user.reset_code = user.reset_expires_at = None
    user.deleted_at = datetime.now(timezone.utc)
    db.commit()
