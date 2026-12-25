"""
Incident response (Phase 4.9a): stages, ownership, tasks, links, closure, timeline.

* Every change is written to the incident's timeline and the audit log.
* A closed incident is read-only until it is reopened.
* Closing needs a root cause and a summary; high and critical also need lessons
  learned; incidents that are or were critical also need a second person
  holding incidents:approve.
* Links only show records the reader may open. Timeline entries therefore never
  name a linked record.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.endpoint import Device
from app.models.forensics import ForensicCase
from app.models.incident import (ActionStatus, Incident, IncidentAction, IncidentEvent, IncidentLink, IncidentNote,
                                 IncidentPlaybook, IncidentSeverity, IncidentStatus, IncidentTask, TaskStatus)
from app.models.phishing import PhishingAnalysis
from app.models.siem import SiemAlert
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.services import alert_channels
from app.services.audit_log import record_audit_log
from app.services.incident_playbooks import BUILT_IN
from app.services.incident_workflow import is_valid_transition
from app.services.notifications import eligible, notify, settle
from app.services.organization_service import members_with, people

DUE_DAYS = {IncidentSeverity.CRITICAL: 1, IncidentSeverity.HIGH: 3, IncidentSeverity.MEDIUM: 7,
            IncidentSeverity.LOW: 30}
OPEN_ACTIONS = (ActionStatus.PENDING, ActionStatus.APPROVED)
FINISHED = (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)
MAX_TASKS = 200
MAX_LINKS = 100
MAX_PLAYBOOKS = 50
TIMELINE_LIMIT = 500


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


def _conflict(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, detail)


def _log(db: Session, ctx: TenantContext, incident: Incident, action: str, details: str = "") -> None:
    db.add(IncidentEvent(organization_id=incident.organization_id, incident_id=incident.id, actor_id=ctx.user_id,
                         action=action, details=details, created_at=_now()))
    record_audit_log(db, ctx.user_id, f"incident.{action}", details=f"{incident.id} {details}"[:1000],
                     organization_id=ctx.org_id, commit=False)
    incident.updated_at = _now()


def _locked(db: Session, ctx: TenantContext, incident_id, allow_closed: bool = False) -> Incident:
    """The caller's incident, with its row held until commit."""
    incident = get_owned_or_404(db, Incident, incident_id, ctx, "Incident")
    incident = (db.query(Incident).filter(Incident.id == incident.id)
                .with_for_update().populate_existing().one())
    if incident.status == IncidentStatus.CLOSED and not allow_closed:
        raise _conflict("This incident is closed. Reopen it to make changes.")
    return incident


def _due(severity: IncidentSeverity, start: datetime) -> datetime:
    return _utc(start) + timedelta(days=DUE_DAYS[severity])


# --------------------------------------------------------------------------
# create and update
# --------------------------------------------------------------------------

def new_incident(ctx: TenantContext, **fields) -> Incident:
    """An unsaved incident with its due date set."""
    now = _now()
    return Incident(created_by=ctx.user_id, organization_id=ctx.org_id, created_at=now,
                    due_at=_due(fields["severity"], now), **fields)


def create_incident(db: Session, ctx: TenantContext, payload) -> Incident:
    incident = new_incident(ctx, title=payload.title, description=payload.description, severity=payload.severity,
                            source_type=payload.source_type, source_id=payload.source_id)
    db.add(incident)
    db.flush()
    record_audit_log(db, ctx.user_id, "incident.created", details=str(incident.id), organization_id=ctx.org_id,
                     commit=False)
    db.commit()
    return incident


def list_assignees(db: Session, ctx: TenantContext) -> list[dict]:
    return [{"user_id": u.id, "name": u.full_name, "email": u.email, "role": role.value}
            for u, role in members_with(db, ctx.org_id, P.INCIDENTS_MANAGE).order_by(User.full_name).limit(500)]


def _assignee(db: Session, ctx: TenantContext, user_id) -> User:
    # An ACTIVE member of THIS organization whose role can work incidents, never a user from another tenant.
    row = members_with(db, ctx.org_id, P.INCIDENTS_MANAGE).filter(User.id == user_id).first()
    if row is None:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Incidents can only be assigned to an active member of this organization whose role can manage incidents.",
        )
    return row[0]


def update_incident(db: Session, ctx: TenantContext, incident_id, changes: dict) -> Incident:
    new_status = changes.get("status")
    incident = _locked(db, ctx, incident_id, allow_closed=new_status == IncidentStatus.OPEN)

    if new_status and new_status != incident.status:
        if new_status == IncidentStatus.CLOSED:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "Close an incident with its root cause and summary, after it is resolved.")
        if not is_valid_transition(incident.status, new_status):
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                f"Cannot move an incident from '{incident.status.value}' to '{new_status.value}'.")
        old = incident.status
        incident.status = new_status
        if old == IncidentStatus.CLOSED:
            incident.closed_at = None
            incident.root_cause = incident.closing_summary = incident.lessons_learned = ""
            _log(db, ctx, incident, "reopened")
        else:
            _log(db, ctx, incident, "status_changed", f"{old.value} to {new_status.value}")
        if incident.close_requested_by:
            _clear_request(db, incident)
            _log(db, ctx, incident, "close_withdrawn", "The status was changed.")

    new_severity = changes.get("severity")
    if new_severity and new_severity != incident.severity:
        old = incident.severity
        # A due date someone chose is kept; the automatic one follows the severity.
        if incident.due_at and _utc(incident.due_at) == _due(old, incident.created_at):
            incident.due_at = _due(new_severity, incident.created_at)
        incident.severity = new_severity
        _log(db, ctx, incident, "severity_changed", f"{old.value} to {new_severity.value}")

    if "assigned_to" in changes and changes["assigned_to"] != incident.assigned_to:
        user = _assignee(db, ctx, changes["assigned_to"]) if changes["assigned_to"] else None
        incident.assigned_to = user.id if user else None
        _log(db, ctx, incident, "assigned" if user else "unassigned", f"{user.full_name} <{user.email}>" if user else "")
        _tell_assignee(db, ctx, incident, user, f"Incident assigned to you: {incident.title}",
                       "An incident was assigned to you")

    if "due_at" in changes and changes["due_at"] != _utc(incident.due_at):
        incident.due_at = changes["due_at"]
        _log(db, ctx, incident, "due_changed", f"{incident.due_at:%Y-%m-%d %H:%M} UTC" if incident.due_at else "No due date")

    db.commit()
    return incident


def notify_overdue(db: Session) -> int:
    """Tell people once per due date (maintenance tick, all organizations). The assignee is told; when there is
    none, or they can no longer work incidents, everyone who can approve is."""
    now = _now()
    rows = db.query(Incident).filter(
        Incident.due_at < now, Incident.status.not_in(FINISHED), Incident.organization_id.is_not(None),
        or_(Incident.overdue_notified_for.is_(None), Incident.overdue_notified_for != Incident.due_at),
    ).order_by(Incident.due_at).limit(1000).with_for_update(skip_locked=True).all()
    todo: dict = {}
    by_org: dict = {}
    managers: dict = {}
    for incident in rows:
        org_id = incident.organization_id
        incident.overdue_notified_for = incident.due_at
        by_org.setdefault(org_id, []).append(incident)
        users = eligible(db, org_id, "incident_overdue", only=[incident.assigned_to]) if incident.assigned_to else None
        if not users:
            if org_id not in managers:
                managers[org_id] = eligible(db, org_id, "incident_overdue", also=P.INCIDENTS_APPROVE)
            users = managers[org_id]
        for user_id in users:
            todo.setdefault((org_id, user_id), []).append(incident)
    for (org_id, user_id), items in sorted(todo.items(), key=lambda entry: str(entry[0])):
        worst = min(items, key=lambda i: DUE_DAYS[i.severity])
        notify(db, org_id, [user_id], "incident_overdue", f"Overdue: {worst.title}", "An incident is overdue",
               group="overdue", target_id=worst.id, severity=worst.severity.value, n=len(items),
               many="{n} incidents are overdue")
    for org_id, items in by_org.items():
        worst = min(items, key=lambda i: DUE_DAYS[i.severity])
        alert_channels.post(db, org_id, "incident_overdue", "An incident is overdue", group="overdue",
                            target_id=worst.id, severity=worst.severity.value, n=len(items))
    db.commit()
    return len(rows)


def add_note(db: Session, ctx: TenantContext, incident_id, content: str) -> IncidentNote:
    incident = _locked(db, ctx, incident_id)
    note = IncidentNote(incident_id=incident.id, author_id=ctx.user_id, content=content)
    db.add(note)
    incident.updated_at = _now()
    db.commit()
    db.refresh(note)
    return note


# --------------------------------------------------------------------------
# closing
# --------------------------------------------------------------------------

def _clear_request(db: Session, incident: Incident) -> None:
    incident.close_requested_by = incident.close_requested_at = None
    settle_approvals(db, incident)


def settle_approvals(db: Session, incident: Incident) -> None:
    """Take the approval notifications away once nothing on the incident waits for a decision."""
    db.flush()
    if incident.close_requested_by is None and db.query(IncidentAction.id).filter(
            IncidentAction.incident_id == incident.id, IncidentAction.status == ActionStatus.PENDING).first() is None:
        settle(db, incident.organization_id, "approval_needed", incident.id)


def _tell_assignee(db: Session, ctx: TenantContext, incident: Incident, user: User | None, title: str,
                   email_text: str) -> None:
    if user and user.id != ctx.user_id:
        notify(db, ctx.org_id, [user.id], "incident_assigned", title, email_text, group=str(incident.id),
               target_id=incident.id, severity=incident.severity.value,
               many="{n} assignments to you in: " + incident.title.replace("{", "(").replace("}", ")"))


def tell_requester(db: Session, ctx: TenantContext, incident: Incident, user_id, text: str) -> None:
    """The outcome of someone's request. Nobody is told about their own decisions."""
    if user_id != ctx.user_id:
        notify(db, ctx.org_id, eligible(db, ctx.org_id, "approval_result", only=[user_id]), "approval_result",
               f"{text}: {incident.title}", "Someone decided on a request you made", group=f"{incident.id}:{text}",
               target_id=incident.id, severity=incident.severity.value)


def _needs_approval(db: Session, incident: Incident) -> bool:
    """Critical now or at any time before: lowering the severity must not avoid the approval."""
    return incident.severity == IncidentSeverity.CRITICAL or db.query(IncidentEvent.id).filter(
        IncidentEvent.incident_id == incident.id, IncidentEvent.action == "severity_changed",
        IncidentEvent.details.startswith("critical to ")).first() is not None


def _assert_ready_to_close(db: Session, incident: Incident) -> None:
    if incident.status != IncidentStatus.RESOLVED:
        raise _conflict("Set the incident to resolved before closing it.")
    left = db.query(IncidentTask.id).filter(IncidentTask.incident_id == incident.id,
                                            IncidentTask.status == TaskStatus.OPEN).count()
    if left:
        raise _conflict(f"Finish or skip the {left} open task(s) first.")
    waiting = db.query(IncidentAction.id).filter(IncidentAction.incident_id == incident.id,
                                                 IncidentAction.status.in_(OPEN_ACTIONS)).count()
    if waiting:
        raise _conflict(f"{waiting} response action(s) still wait for a decision or a result.")


def _close(db: Session, ctx: TenantContext, incident: Incident, note: str = "") -> None:
    incident.status, incident.closed_at = IncidentStatus.CLOSED, _now()
    _clear_request(db, incident)
    # Reopening clears the fields, so the conclusion is also kept in the timeline.
    text = f"Root cause: {incident.root_cause}\nSummary: {incident.closing_summary}"
    if incident.lessons_learned:
        text += f"\nLessons learned: {incident.lessons_learned}"
    _log(db, ctx, incident, "closed", f"{note}\n{text}".strip())


def close_incident(db: Session, ctx: TenantContext, incident_id, payload) -> Incident:
    incident = _locked(db, ctx, incident_id)
    _assert_ready_to_close(db, incident)
    if incident.close_requested_by:
        raise _conflict("Someone already asked to close this incident. It waits for a decision.")
    lessons = payload.lessons_learned.strip()
    if incident.severity in (IncidentSeverity.HIGH, IncidentSeverity.CRITICAL) and not lessons:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "High and critical incidents also need lessons learned.")
    incident.root_cause, incident.closing_summary, incident.lessons_learned = (
        payload.root_cause, payload.summary, lessons)
    if not _needs_approval(db, incident):
        _close(db, ctx, incident)
    elif members_with(db, ctx.org_id, P.INCIDENTS_APPROVE).filter(User.id != ctx.user_id).first() is None:
        # Otherwise a one-person organization could never close a critical incident.
        _close(db, ctx, incident, "Closed without a second approval: nobody else in the organization can approve.")
    else:
        incident.close_requested_by, incident.close_requested_at = ctx.user_id, _now()
        _log(db, ctx, incident, "close_requested")
        notify(db, ctx.org_id, eligible(db, ctx.org_id, "approval_needed", exclude=ctx.user_id), "approval_needed",
               f"Closing waits for your approval: {incident.title}", "A request to close an incident waits for approval",
               group=str(incident.id), target_id=incident.id, severity=incident.severity.value,
               many="{n} requests wait for your approval")
        alert_channels.post(db, ctx.org_id, "approval_needed", "A request to close an incident waits for approval",
                            group=str(incident.id), target_id=incident.id, severity=incident.severity.value)
    db.commit()
    return incident


def decide_close(db: Session, ctx: TenantContext, incident_id, reject_reason: str | None = None) -> Incident:
    incident = _locked(db, ctx, incident_id)
    if incident.close_requested_by is None:
        raise _conflict("Nobody has asked to close this incident.")
    if incident.close_requested_by == ctx.user_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Another person must decide on your request.")
    if reject_reason is None:
        _assert_ready_to_close(db, incident)
        requester = db.get(User, incident.close_requested_by)
        tell_requester(db, ctx, incident, requester.id, "Closing approved")
        _close(db, ctx, incident, f"Approved. Requested by {requester.full_name} <{requester.email}>.")
    else:
        tell_requester(db, ctx, incident, incident.close_requested_by, "Closing rejected")
        _clear_request(db, incident)
        _log(db, ctx, incident, "close_rejected", reject_reason)
    db.commit()
    return incident


# --------------------------------------------------------------------------
# tasks and playbooks
# --------------------------------------------------------------------------

def _add_tasks(db: Session, ctx: TenantContext, incident: Incident, steps: list[dict], playbook: str = "",
               assigned_to=None) -> None:
    count, last = db.query(func.count(IncidentTask.id), func.max(IncidentTask.position)).filter(
        IncidentTask.incident_id == incident.id).one()
    if count + len(steps) > MAX_TASKS:
        raise _conflict(f"An incident can have at most {MAX_TASKS} tasks.")
    for offset, step in enumerate(steps, start=(last or 0) + 1):
        db.add(IncidentTask(organization_id=incident.organization_id, incident_id=incident.id, position=offset,
                            title=step["title"], details=step["details"], playbook=playbook, created_by=ctx.user_id,
                            assigned_to=assigned_to, status=TaskStatus.OPEN, skip_reason=""))


def _withdraw_for_new_work(db: Session, ctx: TenantContext, incident: Incident) -> None:
    if incident.close_requested_by:
        _clear_request(db, incident)
        _log(db, ctx, incident, "close_withdrawn", "Work was added.")


def add_task(db: Session, ctx: TenantContext, incident_id, payload) -> Incident:
    incident = _locked(db, ctx, incident_id)
    user = _assignee(db, ctx, payload.assigned_to) if payload.assigned_to else None
    _add_tasks(db, ctx, incident, [{"title": payload.title, "details": payload.details.strip()}],
               assigned_to=user.id if user else None)
    _log(db, ctx, incident, "task_added", payload.title)
    _tell_assignee(db, ctx, incident, user, f"Task assigned to you in: {incident.title}",
                   "A task in an incident was assigned to you")
    _withdraw_for_new_work(db, ctx, incident)
    db.commit()
    return incident


def update_task(db: Session, ctx: TenantContext, incident_id, task_id, changes: dict) -> Incident:
    incident = _locked(db, ctx, incident_id)
    task = get_owned_or_404(db, IncidentTask, task_id, ctx, "Task")
    if task.incident_id != incident.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Task not found.")
    if "assigned_to" in changes and changes["assigned_to"] != task.assigned_to:
        user = _assignee(db, ctx, changes["assigned_to"]) if changes["assigned_to"] else None
        task.assigned_to = user.id if user else None
        _log(db, ctx, incident, "task_assigned", f"{task.title}: {user.full_name if user else 'nobody'}")
        _tell_assignee(db, ctx, incident, user, f"Task assigned to you in: {incident.title}",
                       "A task in an incident was assigned to you")
    new = changes.get("status")
    if new and new != task.status:
        reason = (changes.get("skip_reason") or "").strip()
        if new == TaskStatus.SKIPPED and not reason:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Explain why this task is skipped.")
        task.status = new
        task.skip_reason = reason if new == TaskStatus.SKIPPED else ""
        task.finished_by, task.finished_at = (None, None) if new == TaskStatus.OPEN else (ctx.user_id, _now())
        action = {TaskStatus.OPEN: "task_reopened", TaskStatus.DONE: "task_done", TaskStatus.SKIPPED: "task_skipped"}[new]
        _log(db, ctx, incident, action, task.title + (f": {reason}" if new == TaskStatus.SKIPPED else ""))
        if new == TaskStatus.OPEN:
            _withdraw_for_new_work(db, ctx, incident)
    db.commit()
    return incident


def _own_playbook(p: IncidentPlaybook) -> dict:
    return {"id": str(p.id), "built_in": False, "name": p.name, "description": p.description,
            "steps": json.loads(p.steps_json)}


def _built_in(key: str) -> dict:
    p = BUILT_IN[key]
    return {"id": key, "built_in": True, "name": p["name"], "description": p["description"],
            "steps": [{"title": t, "details": d} for t, d in p["steps"]]}


def list_playbooks(db: Session, ctx: TenantContext) -> list[dict]:
    own = db.query(IncidentPlaybook).filter(IncidentPlaybook.organization_id == ctx.org_id).order_by(
        IncidentPlaybook.name)
    return [_built_in(key) for key in BUILT_IN] + [_own_playbook(p) for p in own]


def save_playbook(db: Session, ctx: TenantContext, payload, playbook_id=None) -> dict:
    mine = db.query(IncidentPlaybook).filter(IncidentPlaybook.organization_id == ctx.org_id)
    playbook = get_owned_or_404(db, IncidentPlaybook, playbook_id, ctx, "Playbook") if playbook_id else None
    names = {p["name"].lower() for p in BUILT_IN.values()} | {
        p.name.lower() for p in mine if playbook is None or p.id != playbook.id}
    if payload.name.lower() in names:
        raise _conflict("A playbook with this name already exists.")
    if playbook is None:
        if mine.count() >= MAX_PLAYBOOKS:
            raise _conflict(f"An organization can have at most {MAX_PLAYBOOKS} playbooks.")
        playbook = IncidentPlaybook(organization_id=ctx.org_id)
        db.add(playbook)
    playbook.name, playbook.description = payload.name, payload.description.strip()
    playbook.steps_json = json.dumps([s.model_dump() for s in payload.steps])
    playbook.updated_by = ctx.user_id
    record_audit_log(db, ctx.user_id, "incident.playbook_saved", details=payload.name, organization_id=ctx.org_id,
                     commit=False)
    db.commit()
    return _own_playbook(playbook)


def delete_playbook(db: Session, ctx: TenantContext, playbook_id) -> None:
    """Tasks already copied into incidents stay."""
    playbook = get_owned_or_404(db, IncidentPlaybook, playbook_id, ctx, "Playbook")
    record_audit_log(db, ctx.user_id, "incident.playbook_deleted", details=playbook.name, organization_id=ctx.org_id,
                     commit=False)
    db.delete(playbook)
    db.commit()


def apply_playbook(db: Session, ctx: TenantContext, incident_id, key: str) -> Incident:
    incident = _locked(db, ctx, incident_id)
    playbook = _built_in(key) if key in BUILT_IN else _own_playbook(
        get_owned_or_404(db, IncidentPlaybook, key, ctx, "Playbook"))
    if db.query(IncidentTask.id).filter(IncidentTask.incident_id == incident.id,
                                        IncidentTask.playbook == playbook["name"]).first():
        raise _conflict("This playbook was already added to the incident.")
    _add_tasks(db, ctx, incident, playbook["steps"], playbook["name"])
    _log(db, ctx, incident, "playbook_added", f"{playbook['name']} ({len(playbook['steps'])} tasks)")
    _withdraw_for_new_work(db, ctx, incident)
    db.commit()
    return incident


# --------------------------------------------------------------------------
# links
# --------------------------------------------------------------------------

_KINDS = {
    "alert": (P.SIEM_READ, SiemAlert, SiemAlert.title, "SIEM alert"),
    "device": (P.ENDPOINTS_READ, Device, Device.hostname, "Device"),
    "vulnerability": (P.VULNS_READ, Vulnerability, Vulnerability.title, "Vulnerability"),
    "phishing": (P.PHISHING_READ, PhishingAnalysis, PhishingAnalysis.input_preview, "Phishing analysis"),
    "case": (P.FORENSICS_READ, ForensicCase, ForensicCase.title, "Forensic case"),
}


def _visible(db: Session, ctx: TenantContext, kind: str):
    """Records of this kind the caller may open, or None without the permission."""
    from app.services.case_service import visible_case_ids

    permission, model, _, _ = _KINDS[kind]
    if not ctx.has(permission):
        return None
    query = db.query(model).filter(model.organization_id == ctx.org_id)
    return query.filter(model.id.in_(visible_case_ids(ctx))) if kind == "case" else query


def _record_label(kind: str, record) -> str:
    text = getattr(record, _KINDS[kind][2].key) or "Untitled"
    return (f"#{record.number} {text}" if kind == "case" else text)[:300]


def link_options(db: Session, ctx: TenantContext, kind: str, q: str) -> list[dict]:
    query = _visible(db, ctx, kind)
    if query is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role cannot open these records.")
    _, model, column, _ = _KINDS[kind]
    if q.strip():
        query = query.filter(column.icontains(q.strip(), autoescape=True))
    if kind == "alert":
        query = query.filter(SiemAlert.incident_id.is_(None))
    newest = Device.last_seen_at if kind == "device" else model.created_at
    return [{"id": r.id, "label": _record_label(kind, r)} for r in query.order_by(newest.desc()).limit(20)]


def add_link(db: Session, ctx: TenantContext, incident_id, kind: str, target_id: uuid.UUID) -> Incident:
    incident = _locked(db, ctx, incident_id)
    query = _visible(db, ctx, kind)
    record = query.filter(_KINDS[kind][1].id == target_id).with_for_update().first() if query is not None else None
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Record not found.")
    if kind == "alert":
        if record.incident_id:
            raise _conflict("This alert is already linked to an incident.")
        record.incident_id = incident.id
    else:
        links = db.query(IncidentLink).filter(IncidentLink.incident_id == incident.id)
        if links.filter(IncidentLink.kind == kind, IncidentLink.target_id == target_id).first() or (
                kind == "case" and record.incident_id == incident.id):
            raise _conflict("This record is already linked.")
        if links.count() >= MAX_LINKS:
            raise _conflict(f"An incident can have at most {MAX_LINKS} links.")
        db.add(IncidentLink(organization_id=ctx.org_id, incident_id=incident.id, kind=kind, target_id=target_id,
                            label=_record_label(kind, record), added_by=ctx.user_id))
    _log(db, ctx, incident, "link_added", _KINDS[kind][3])
    db.commit()
    return incident


def remove_link(db: Session, ctx: TenantContext, incident_id, kind: str, target_id: uuid.UUID) -> Incident:
    incident = _locked(db, ctx, incident_id)
    link = next((item for item in _links(db, ctx, incident)[0]
                 if item["kind"] == kind and item["target_id"] == target_id), None)
    if link is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Link not found.")
    if not link["removable"]:
        raise _conflict("This link belongs to the forensic case. Change it there.")
    if kind == "alert":
        db.query(SiemAlert).filter(SiemAlert.id == target_id, SiemAlert.incident_id == incident.id).update(
            {"incident_id": None}, synchronize_session=False)
    else:
        db.query(IncidentLink).filter(IncidentLink.incident_id == incident.id, IncidentLink.kind == kind,
                                      IncidentLink.target_id == target_id).delete(synchronize_session=False)
    _log(db, ctx, incident, "link_removed", _KINDS[kind][3])
    db.commit()
    return incident


def _links(db: Session, ctx: TenantContext, incident: Incident) -> tuple[list[dict], int]:
    """(links the caller may see, number of others)."""
    out: list[dict] = []
    hidden = 0
    rows = db.query(IncidentLink).filter(IncidentLink.incident_id == incident.id).order_by(
        IncidentLink.created_at).all()
    for kind, (_, model, _, _) in _KINDS.items():
        stored = {r.target_id: r.label for r in rows if r.kind == kind}
        ids = set(stored)
        if kind in ("alert", "case"):
            ids |= {i for (i,) in db.query(model.id).filter(model.incident_id == incident.id)}
        if not ids:
            continue
        query = _visible(db, ctx, kind)
        records = {r.id: r for r in query.filter(model.id.in_(ids))} if query is not None else {}
        for target_id in ids:
            record = records.get(target_id)
            if record is not None:
                out.append({"kind": kind, "target_id": target_id, "label": _record_label(kind, record),
                            "removable": kind == "alert" or target_id in stored})
            elif query is not None and kind != "case":
                out.append({"kind": kind, "target_id": target_id, "label": stored[target_id], "deleted": True,
                            "removable": True})
            else:
                hidden += 1
    out.sort(key=lambda item: (list(_KINDS).index(item["kind"]), item["label"].lower()))
    return out, hidden


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------

def list_incidents(db: Session, ctx: TenantContext, *, status_filter=None, active=False, severity=None,
                   assigned: str | None = None, overdue=False, awaiting=False, q="", limit=100, offset=0) -> list[dict]:
    query = db.query(Incident).filter(Incident.organization_id == ctx.org_id)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if active:
        query = query.filter(Incident.status != IncidentStatus.CLOSED)
    if severity:
        query = query.filter(Incident.severity == severity)
    if assigned == "me":
        query = query.filter(Incident.assigned_to == ctx.user_id)
    elif assigned == "nobody":
        query = query.filter(Incident.assigned_to.is_(None))
    if overdue:
        query = query.filter(Incident.due_at < _now(), Incident.status.not_in(FINISHED))
    if awaiting:
        query = query.filter(or_(Incident.close_requested_by.is_not(None), Incident.id.in_(
            db.query(IncidentAction.incident_id).filter(IncidentAction.organization_id == ctx.org_id,
                                                        IncidentAction.status == ActionStatus.PENDING))))
    if q.strip():
        query = query.filter(Incident.title.icontains(q.strip(), autoescape=True))
    rows = query.order_by(Incident.created_at.desc(), Incident.id).offset(offset).limit(limit).all()
    open_tasks = dict(db.query(IncidentTask.incident_id, func.count(IncidentTask.id)).filter(
        IncidentTask.incident_id.in_([i.id for i in rows]), IncidentTask.status == TaskStatus.OPEN
    ).group_by(IncidentTask.incident_id).all())
    waiting = {i for (i,) in db.query(IncidentAction.incident_id).filter(
        IncidentAction.incident_id.in_([i.id for i in rows]), IncidentAction.status == ActionStatus.PENDING)}
    who = people(db, (i.assigned_to for i in rows))
    return [_summary(i, who, open_tasks.get(i.id, 0), i.id in waiting) for i in rows]


def _summary(i: Incident, who: dict, open_tasks: int, action_waits: bool) -> dict:
    due = _utc(i.due_at)
    return {"id": i.id, "title": i.title, "status": i.status, "severity": i.severity, "assigned_to": i.assigned_to,
            "assignee": who.get(i.assigned_to), "created_at": i.created_at, "due_at": due,
            "overdue": bool(due and due < _now() and i.status not in FINISHED), "open_tasks": open_tasks,
            "awaiting_approval": i.close_requested_by is not None or action_waits}


def detail(db: Session, ctx: TenantContext, incident: Incident) -> dict:
    from app.services import incident_actions

    actions = db.query(IncidentAction).filter(IncidentAction.incident_id == incident.id).order_by(
        IncidentAction.requested_at.desc()).all()
    tasks = db.query(IncidentTask).filter(IncidentTask.incident_id == incident.id).order_by(IncidentTask.position).all()
    notes = db.query(IncidentNote).filter(IncidentNote.incident_id == incident.id).order_by(
        IncidentNote.created_at).all()
    events = db.query(IncidentEvent).filter(IncidentEvent.incident_id == incident.id).order_by(
        IncidentEvent.created_at.desc()).limit(TIMELINE_LIMIT).all()
    who = people(db, [incident.created_by, incident.assigned_to, incident.close_requested_by,
                      *(n.author_id for n in notes), *(e.actor_id for e in events),
                      *(t.assigned_to for t in tasks), *(t.finished_by for t in tasks),
                      *(p for a in actions for p in (a.requested_by, a.decided_by, a.finished_by))])
    items = [{"time": _utc(e.created_at), "kind": "event", "actor": who[e.actor_id], "action": e.action,
              "text": e.details} for e in events]
    items += [{"time": _utc(n.created_at), "kind": "note", "actor": who[n.author_id], "action": "note",
               "text": n.content} for n in notes]
    items.sort(key=lambda item: item["time"], reverse=True)
    items = items[:TIMELINE_LIMIT]
    items.append({"time": _utc(incident.created_at), "kind": "event", "actor": who[incident.created_by],
                  "action": "created", "text": ""})
    links, hidden = _links(db, ctx, incident)
    pending = None
    if incident.close_requested_by:
        pending = {"requested_by": who[incident.close_requested_by], "requested_at": incident.close_requested_at,
                   "can_decide": ctx.has(P.INCIDENTS_APPROVE) and incident.close_requested_by != ctx.user_id}
    return {
        **_summary(incident, who, sum(t.status == TaskStatus.OPEN for t in tasks),
                   any(a.status == ActionStatus.PENDING for a in actions)),
        "created_by": incident.created_by, "reporter": who[incident.created_by], "description": incident.description,
        "source_type": incident.source_type, "source_id": incident.source_id, "updated_at": incident.updated_at,
        "closed_at": incident.closed_at, "root_cause": incident.root_cause,
        "closing_summary": incident.closing_summary, "lessons_learned": incident.lessons_learned,
        "pending_close": pending, "close_needs_approval": _needs_approval(db, incident),
        "next_statuses": [s for s in IncidentStatus if s not in (incident.status, IncidentStatus.CLOSED)
                          and is_valid_transition(incident.status, s)],
        "tasks": [{"id": t.id, "title": t.title, "details": t.details, "playbook": t.playbook, "status": t.status,
                   "skip_reason": t.skip_reason, "assignee": who.get(t.assigned_to),
                   "finished_by": who.get(t.finished_by), "finished_at": t.finished_at} for t in tasks],
        "actions": [incident_actions.view(ctx, a, who) for a in actions],
        "two_person_actions": ctx.organization.two_person_actions,
        "links": links, "hidden_links": hidden, "notes": notes, "timeline": items,
    }


def export_report(db: Session, ctx: TenantContext, incident_id) -> bytes:
    from app.services.incident_actions import KINDS as ACTION_KINDS
    from app.services.incident_report import build_incident_report

    incident = get_owned_or_404(db, Incident, incident_id, ctx, "Incident")
    record_audit_log(db, ctx.user_id, "incident.report_exported", details=str(incident.id),
                     organization_id=ctx.org_id)
    kinds = {kind: spec[3] for kind, spec in _KINDS.items()}
    return build_incident_report(ctx.organization.name, ctx.user.email, detail(db, ctx, incident), kinds,
                                 {kind: spec[0] for kind, spec in ACTION_KINDS.items()})
