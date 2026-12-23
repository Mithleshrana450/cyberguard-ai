import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.permissions import (INCIDENTS_APPROVE, INCIDENTS_COMMENT, INCIDENTS_CREATE, INCIDENTS_MANAGE,
                                  INCIDENTS_READ, REPORTS_EXPORT)
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.schemas import incident as s
from app.schemas.forensic_cases import Assignee
from app.services import incident_actions as actions
from app.services import incident_service as svc

router = APIRouter(prefix="/incidents", tags=["Incident Management"])
_read = Depends(require_perm(INCIDENTS_READ))
_manage = Depends(require_perm(INCIDENTS_MANAGE))
_approve = Depends(require_perm(INCIDENTS_APPROVE))
_write_limit = [Depends(rate_limit("incident_write", 120, 600))]


@router.post("", response_model=s.IncidentResponse, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("incident_create", 30, 600))])
def create(payload: s.IncidentCreate, db: Session = Depends(get_db),
           ctx: TenantContext = Depends(require_perm(INCIDENTS_CREATE, INCIDENTS_READ))):
    return svc.detail(db, ctx, svc.create_incident(db, ctx, payload))


@router.get("", response_model=list[s.IncidentListItem])
def list_incidents(
    status_filter: IncidentStatus | None = None, active: bool = False, severity: IncidentSeverity | None = None,
    assigned: Literal["me", "nobody"] | None = None, overdue: bool = False, awaiting_approval: bool = False,
    q: str = Query("", max_length=100), limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db), ctx: TenantContext = _read,
):
    return svc.list_incidents(db, ctx, status_filter=status_filter, active=active, severity=severity,
                              assigned=assigned, overdue=overdue, awaiting=awaiting_approval, q=q, limit=limit,
                              offset=offset)


# Fixed paths come before /{incident_id}.
@router.get("/assignees", response_model=list[Assignee])
def assignees(db: Session = Depends(get_db), ctx: TenantContext = _manage):
    return svc.list_assignees(db, ctx)


@router.get("/link-options", response_model=list[s.LinkOption])
def link_options(kind: s.LinkKind, q: str = Query("", max_length=100), db: Session = Depends(get_db),
                 ctx: TenantContext = _manage):
    return svc.link_options(db, ctx, kind, q)


@router.get("/action-options", response_model=list[s.LinkOption])
def action_options(kind: Literal["revoke_device", "revoke_key", "suspend_member"], q: str = Query("", max_length=100),
                   db: Session = Depends(get_db), ctx: TenantContext = _manage):
    return actions.options(db, ctx, kind, q)


@router.get("/playbooks", response_model=list[s.PlaybookOut])
def playbooks(db: Session = Depends(get_db), ctx: TenantContext = _read):
    return svc.list_playbooks(db, ctx)


@router.post("/playbooks", response_model=s.PlaybookOut, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def create_playbook(payload: s.PlaybookWrite, db: Session = Depends(get_db), ctx: TenantContext = _approve):
    return svc.save_playbook(db, ctx, payload)


@router.put("/playbooks/{playbook_id}", response_model=s.PlaybookOut, dependencies=_write_limit)
def update_playbook(playbook_id: str, payload: s.PlaybookWrite, db: Session = Depends(get_db),
                    ctx: TenantContext = _approve):
    return svc.save_playbook(db, ctx, payload, playbook_id)


@router.delete("/playbooks/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=_write_limit)
def delete_playbook(playbook_id: str, db: Session = Depends(get_db), ctx: TenantContext = _approve):
    svc.delete_playbook(db, ctx, playbook_id)


@router.get("/{incident_id}", response_model=s.IncidentResponse)
def get_incident(incident_id: str, db: Session = Depends(get_db), ctx: TenantContext = _read):
    return svc.detail(db, ctx, get_owned_or_404(db, Incident, incident_id, ctx, "Incident"))


@router.patch("/{incident_id}", response_model=s.IncidentResponse, dependencies=_write_limit)
def update(incident_id: str, payload: s.IncidentUpdate, db: Session = Depends(get_db), ctx: TenantContext = _manage):
    return svc.detail(db, ctx, svc.update_incident(db, ctx, incident_id, payload.model_dump(exclude_unset=True)))


@router.post("/{incident_id}/notes", response_model=s.NoteResponse, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def create_note(incident_id: str, payload: s.NoteCreate, db: Session = Depends(get_db),
                ctx: TenantContext = Depends(require_perm(INCIDENTS_READ, INCIDENTS_COMMENT))):
    return svc.add_note(db, ctx, incident_id, payload.content)


@router.post("/{incident_id}/close", response_model=s.IncidentResponse, dependencies=_write_limit)
def close(incident_id: str, payload: s.CloseRequest, db: Session = Depends(get_db), ctx: TenantContext = _manage):
    """Closes the incident, or asks for approval when it is critical."""
    return svc.detail(db, ctx, svc.close_incident(db, ctx, incident_id, payload))


@router.post("/{incident_id}/close/approve", response_model=s.IncidentResponse, dependencies=_write_limit)
def approve_close(incident_id: str, db: Session = Depends(get_db), ctx: TenantContext = _approve):
    return svc.detail(db, ctx, svc.decide_close(db, ctx, incident_id))


@router.post("/{incident_id}/close/reject", response_model=s.IncidentResponse, dependencies=_write_limit)
def reject_close(incident_id: str, payload: s.CloseRejection, db: Session = Depends(get_db),
                 ctx: TenantContext = _approve):
    return svc.detail(db, ctx, svc.decide_close(db, ctx, incident_id, payload.reason))


@router.post("/{incident_id}/tasks", response_model=s.IncidentResponse, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def add_task(incident_id: str, payload: s.TaskCreate, db: Session = Depends(get_db), ctx: TenantContext = _manage):
    return svc.detail(db, ctx, svc.add_task(db, ctx, incident_id, payload))


@router.patch("/{incident_id}/tasks/{task_id}", response_model=s.IncidentResponse, dependencies=_write_limit)
def update_task(incident_id: str, task_id: str, payload: s.TaskUpdate, db: Session = Depends(get_db),
                ctx: TenantContext = _manage):
    return svc.detail(db, ctx, svc.update_task(db, ctx, incident_id, task_id, payload.model_dump(exclude_unset=True)))


@router.post("/{incident_id}/playbook", response_model=s.IncidentResponse, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def apply_playbook(incident_id: str, payload: s.PlaybookApply, db: Session = Depends(get_db),
                   ctx: TenantContext = _manage):
    return svc.detail(db, ctx, svc.apply_playbook(db, ctx, incident_id, payload.playbook))


@router.post("/{incident_id}/links", response_model=s.IncidentResponse, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def add_link(incident_id: str, payload: s.LinkCreate, db: Session = Depends(get_db), ctx: TenantContext = _manage):
    return svc.detail(db, ctx, svc.add_link(db, ctx, incident_id, payload.kind, payload.target_id))


@router.delete("/{incident_id}/links/{kind}/{target_id}", response_model=s.IncidentResponse,
               dependencies=_write_limit)
def remove_link(incident_id: str, kind: s.LinkKind, target_id: uuid.UUID, db: Session = Depends(get_db),
                ctx: TenantContext = _manage):
    return svc.detail(db, ctx, svc.remove_link(db, ctx, incident_id, kind, target_id))


@router.post("/{incident_id}/actions", response_model=s.IncidentResponse, status_code=status.HTTP_201_CREATED,
             dependencies=_write_limit)
def request_action(incident_id: str, payload: s.ActionCreate, db: Session = Depends(get_db),
                   ctx: TenantContext = _manage):
    """Ask for a response action. Nothing happens until someone approves it."""
    return svc.detail(db, ctx, actions.request(db, ctx, incident_id, payload))


@router.post("/{incident_id}/actions/{action_id}/approve", response_model=s.IncidentResponse,
             dependencies=_write_limit)
def approve_action(incident_id: str, action_id: str, db: Session = Depends(get_db), ctx: TenantContext = _approve):
    """Approve the action. Everything except manual actions runs at once."""
    return svc.detail(db, ctx, actions.approve(db, ctx, incident_id, action_id))


@router.post("/{incident_id}/actions/{action_id}/reject", response_model=s.IncidentResponse,
             dependencies=_write_limit)
def reject_action(incident_id: str, action_id: str, payload: s.ActionReject, db: Session = Depends(get_db),
                  ctx: TenantContext = _approve):
    return svc.detail(db, ctx, actions.reject(db, ctx, incident_id, action_id, payload.reason))


@router.post("/{incident_id}/actions/{action_id}/withdraw", response_model=s.IncidentResponse,
             dependencies=_write_limit)
def withdraw_action(incident_id: str, action_id: str, db: Session = Depends(get_db), ctx: TenantContext = _manage):
    return svc.detail(db, ctx, actions.withdraw(db, ctx, incident_id, action_id))


@router.post("/{incident_id}/actions/{action_id}/finish", response_model=s.IncidentResponse,
             dependencies=_write_limit)
def finish_action(incident_id: str, action_id: str, payload: s.ActionFinish, db: Session = Depends(get_db),
                  ctx: TenantContext = _manage):
    """Record the result of an approved manual action."""
    return svc.detail(db, ctx, actions.finish(db, ctx, incident_id, action_id, payload.done, payload.note))


@router.get("/{incident_id}/report.pdf", dependencies=[Depends(rate_limit("incident_report", 20, 600))])
def report(incident_id: str, db: Session = Depends(get_db),
           ctx: TenantContext = Depends(require_perm(INCIDENTS_READ, REPORTS_EXPORT))):
    pdf = svc.export_report(db, ctx, incident_id)
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="incident-{incident_id[:8]}.pdf"'})
