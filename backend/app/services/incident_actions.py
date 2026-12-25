"""
Response actions on an incident (Phase 4.9b).

* Someone who works incidents asks; nothing happens until a person approves.
  No other code, and no AI feature, creates or approves actions.
* The approver needs incidents:approve and the permission the action itself
  needs (suspending a member also needs members:manage). The change is made in
  the approver's name through the same service functions as the normal pages,
  so their safeguards apply.
* The person who asked cannot approve, unless an owner turned the
  organization's two-person rule off.
* If a change fails, nothing is changed and the request stays open.
* Manual actions (firewall, isolation, passwords) are not carried out by this
  application. People do them elsewhere and record the result here.
"""

from __future__ import annotations

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.endpoint import Device
from app.models.incident import ActionStatus, Incident, IncidentAction
from app.models.organization import MemberStatus, OrganizationMember
from app.models.siem import SiemIngestKey
from app.models.threat_intel import Verdict
from app.models.user import User
from app.services import alert_channels, endpoint_service, ioc_service, organization_service, siem_pipeline
from app.services import threat_intel_analysis as tia
from app.services.incident_service import (_conflict, _locked, _log, _now, _withdraw_for_new_work, settle_approvals,
                                           tell_requester)
from app.services.notifications import eligible, notify

MAX_ACTIONS = 100

# kind -> (label, permission to see the target, permission to approve). None: free text, no extra permission.
KINDS: dict[str, tuple[str, str | None, str | None]] = {
    "revoke_device": ("Revoke a device's agent access", P.ENDPOINTS_READ, P.ENDPOINTS_MANAGE),
    "revoke_key": ("Revoke a log source key", P.SIEM_MANAGE, P.SIEM_MANAGE),
    "suspend_member": ("Suspend a member", P.MEMBERS_READ, P.MEMBERS_MANAGE),
    "add_indicator": ("Add a malicious indicator", P.INTEL_READ, P.INTEL_MANAGE),
    "firewall_block": ("Block on the firewall", None, None),
    "isolate_device": ("Isolate a device", None, None),
    "reset_password": ("Reset a password", None, None),
    "other": ("Other action", None, None),
}
MANUAL = {kind for kind, (_, read, _) in KINDS.items() if read is None}


def _forbidden(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, detail)


# --------------------------------------------------------------------------
# asking
# --------------------------------------------------------------------------

def _targets(db: Session, ctx: TenantContext, kind: str):
    """Query of (id, name) the action can still be applied to."""
    if kind == "revoke_device":
        return db.query(Device.id, Device.hostname).filter(
            Device.organization_id == ctx.org_id, Device.revoked_at.is_(None)), Device.id, Device.hostname
    if kind == "revoke_key":
        return db.query(SiemIngestKey.id, SiemIngestKey.name).filter(
            SiemIngestKey.organization_id == ctx.org_id,
            SiemIngestKey.revoked_at.is_(None)), SiemIngestKey.id, SiemIngestKey.name
    name = User.full_name + " <" + User.email + ">"
    return db.query(OrganizationMember.id, name).join(User, User.id == OrganizationMember.user_id).filter(
        OrganizationMember.organization_id == ctx.org_id,
        OrganizationMember.status == MemberStatus.ACTIVE), OrganizationMember.id, name


def _assert_can_see(ctx: TenantContext, kind: str) -> None:
    permission = KINDS[kind][1]
    if permission and not ctx.has(permission):
        raise _forbidden("Your role cannot ask for this action.")


def options(db: Session, ctx: TenantContext, kind: str, q: str) -> list[dict]:
    _assert_can_see(ctx, kind)
    query, _, name = _targets(db, ctx, kind)
    if q.strip():
        query = query.filter(name.icontains(q.strip(), autoescape=True))
    return [{"id": i, "label": label} for i, label in query.order_by(name).limit(50)]


def request(db: Session, ctx: TenantContext, incident_id, payload) -> Incident:
    incident = _locked(db, ctx, incident_id)
    kind, target_id, target = payload.kind, None, payload.target.strip()
    _assert_can_see(ctx, kind)
    if kind in MANUAL:
        if not target:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Describe what should be done.")
    elif kind == "add_indicator":
        try:
            target = ioc_service.detect(target)[1]
        except tia.InvalidIndicatorError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    else:
        query, id_column, _ = _targets(db, ctx, kind)
        row = query.filter(id_column == payload.target_id).first() if payload.target_id else None
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Choose an active device, key or member.")
        target_id, target = row

    existing = db.query(IncidentAction).filter(IncidentAction.incident_id == incident.id)
    if existing.count() >= MAX_ACTIONS:
        raise _conflict(f"An incident can have at most {MAX_ACTIONS} response actions.")
    if existing.filter(IncidentAction.kind == kind, IncidentAction.target_id == target_id,
                       IncidentAction.target == target, IncidentAction.status == ActionStatus.PENDING).first():
        raise _conflict("This action already waits for approval.")
    db.add(IncidentAction(organization_id=ctx.org_id, incident_id=incident.id, kind=kind, target_id=target_id,
                          target=target, reason=payload.reason, status=ActionStatus.PENDING,
                          requested_by=ctx.user_id, requested_at=_now(), result=""))
    # The target is not named: not everyone who reads the incident may see it.
    _log(db, ctx, incident, "action_requested", f"{KINDS[kind][0]}. Reason: {payload.reason}")
    _withdraw_for_new_work(db, ctx, incident)
    # Only people who may really approve this action, never the person who asked.
    notify(db, ctx.org_id, eligible(db, ctx.org_id, "approval_needed", exclude=ctx.user_id, also=KINDS[kind][2]),
           "approval_needed", f"{KINDS[kind][0]} waits for your approval: {incident.title}",
           "A response action waits for approval", group=str(incident.id), target_id=incident.id,
           severity=incident.severity.value, many="{n} requests wait for your approval")
    alert_channels.post(db, ctx.org_id, "approval_needed", "A response action waits for approval",
                        group=str(incident.id), target_id=incident.id, severity=incident.severity.value)
    db.commit()
    return incident


# --------------------------------------------------------------------------
# deciding
# --------------------------------------------------------------------------

def _load(db: Session, ctx: TenantContext, incident_id, action_id, expected: ActionStatus):
    incident = _locked(db, ctx, incident_id)
    action = get_owned_or_404(db, IncidentAction, action_id, ctx, "Action")
    if action.incident_id != incident.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Action not found.")
    db.refresh(action)  # another request may have changed it while this one waited for the lock
    if action.status != expected:
        raise _conflict(f"This action is already {action.status.value}.")
    return incident, action


def _decided(db: Session, ctx: TenantContext, incident: Incident, action: IncidentAction, outcome: str) -> None:
    tell_requester(db, ctx, incident, action.requested_by, f"{outcome}: {KINDS[action.kind][0]}")
    settle_approvals(db, incident)


def _run(db: Session, ctx: TenantContext, action: IncidentAction) -> str:
    """Make the change. Commits together with the action's new status; raises HTTPException when it cannot."""
    if action.kind == "revoke_device":
        endpoint_service.revoke_device(db, ctx, action.target_id)
        return "The device's agent can no longer connect."
    if action.kind == "revoke_key":
        siem_pipeline.revoke_key(db, ctx, action.target_id)
        return "The key no longer accepts logs."
    if action.kind == "suspend_member":
        organization_service.update_member(db, ctx, action.target_id, None, MemberStatus.SUSPENDED, None)
        return "The member can no longer open this organization."
    ioc_service.mark_malicious(db, ctx, action.target, f"Added from incident {action.incident_id}.")
    return "Matching log events now raise SIEM alerts. Traffic is not blocked."


def approve(db: Session, ctx: TenantContext, incident_id, action_id) -> Incident:
    incident, action = _load(db, ctx, incident_id, action_id, ActionStatus.PENDING)
    label, _, permission = KINDS[action.kind]
    own = action.requested_by == ctx.user_id
    if own and ctx.organization.two_person_actions:
        raise _forbidden("Another person must approve your request.")
    if permission and not ctx.has(permission):
        raise _forbidden("Your role cannot make this change, so you cannot approve it.")

    requester = db.get(User, action.requested_by)
    asked = "Approved by the person who asked; the two-person rule is off." if own else (
        f"Requested by {requester.full_name} <{requester.email}>.")
    action.decided_by, action.decided_at = ctx.user_id, _now()
    if action.kind in MANUAL:
        action.status = ActionStatus.APPROVED
        _log(db, ctx, incident, "action_approved", f"{label}. {asked}")
        _decided(db, ctx, incident, action, "Approved, to be done")
        db.commit()
        return incident

    action.status, action.finished_by, action.finished_at = ActionStatus.DONE, ctx.user_id, _now()
    _log(db, ctx, incident, "action_done", f"{label}. {asked}")
    _decided(db, ctx, incident, action, "Approved and done")
    try:
        result = _run(db, ctx, action)
    except HTTPException as exc:
        db.rollback()  # undoes the status too: the request stays open
        incident = _locked(db, ctx, incident_id)
        _log(db, ctx, incident, "action_failed", f"{label}. {exc.detail}")
        db.commit()
        raise
    action.result = result
    db.commit()
    return incident


def reject(db: Session, ctx: TenantContext, incident_id, action_id, reason: str) -> Incident:
    incident, action = _load(db, ctx, incident_id, action_id, ActionStatus.PENDING)
    action.status, action.result = ActionStatus.REJECTED, reason
    action.decided_by, action.decided_at = ctx.user_id, _now()
    _log(db, ctx, incident, "action_rejected", f"{KINDS[action.kind][0]}. {reason}")
    _decided(db, ctx, incident, action, "Rejected")
    db.commit()
    return incident


def withdraw(db: Session, ctx: TenantContext, incident_id, action_id) -> Incident:
    incident, action = _load(db, ctx, incident_id, action_id, ActionStatus.PENDING)
    if action.requested_by != ctx.user_id:
        raise _forbidden("Only the person who asked can withdraw a request.")
    action.status, action.finished_by, action.finished_at = ActionStatus.CANCELLED, ctx.user_id, _now()
    _log(db, ctx, incident, "action_withdrawn", KINDS[action.kind][0])
    settle_approvals(db, incident)
    db.commit()
    return incident


def finish(db: Session, ctx: TenantContext, incident_id, action_id, done: bool, note: str) -> Incident:
    """Record what happened with an approved manual action."""
    incident, action = _load(db, ctx, incident_id, action_id, ActionStatus.APPROVED)
    action.status = ActionStatus.DONE if done else ActionStatus.CANCELLED
    action.result, action.finished_by, action.finished_at = note, ctx.user_id, _now()
    _log(db, ctx, incident, "action_done" if done else "action_not_done", f"{KINDS[action.kind][0]}. {note}")
    tell_requester(db, ctx, incident, action.requested_by, f"{'Done' if done else 'Not done'}: {KINDS[action.kind][0]}")
    db.commit()
    return incident


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------

def view(ctx: TenantContext, a: IncidentAction, who: dict) -> dict:
    _, read, approve_permission = KINDS[a.kind]
    pending = a.status == ActionStatus.PENDING
    own = a.requested_by == ctx.user_id
    approver = pending and ctx.has(P.INCIDENTS_APPROVE)
    return {
        "id": a.id, "kind": a.kind, "manual": a.kind in MANUAL, "reason": a.reason, "status": a.status,
        "result": a.result, "target": a.target if read is None or ctx.has(read) else None,
        "requested_by": who[a.requested_by], "requested_at": a.requested_at,
        "decided_by": who.get(a.decided_by), "decided_at": a.decided_at,
        "finished_by": who.get(a.finished_by), "finished_at": a.finished_at,
        "can_approve": approver and (approve_permission is None or ctx.has(approve_permission))
        and not (own and ctx.organization.two_person_actions),
        "can_reject": approver and not own,
        "can_withdraw": pending and own and ctx.has(P.INCIDENTS_MANAGE),
        "can_finish": a.status == ActionStatus.APPROVED and ctx.has(P.INCIDENTS_MANAGE),
    }
