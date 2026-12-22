from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.rate_limit import rate_limit
from app.core.permissions import INCIDENTS_CREATE, INCIDENTS_MANAGE, INCIDENTS_READ
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.incident import Incident, IncidentStatus
from app.schemas.incident import (
    IncidentCreate,
    IncidentListItem,
    IncidentResponse,
    IncidentUpdate,
    NoteCreate,
    NoteResponse,
)
from app.services.incident_service import add_note, create_incident, update_incident

router = APIRouter(prefix="/incidents", tags=["Incident Management"])


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("incident_create", 30, 600))],
)
def create(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INCIDENTS_CREATE)),
):
    return create_incident(db, ctx, payload)


@router.get("", response_model=list[IncidentListItem])
def list_incidents(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INCIDENTS_READ)),
    status_filter: IncidentStatus | None = None,
    limit: int = Query(100, ge=1, le=200),
):
    query = db.query(Incident).filter(Incident.organization_id == ctx.org_id)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    return query.order_by(Incident.created_at.desc()).limit(limit).all()


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INCIDENTS_READ))
):
    return get_owned_or_404(db, Incident, incident_id, ctx, "Incident")


@router.patch(
    "/{incident_id}",
    response_model=IncidentResponse,
    dependencies=[Depends(rate_limit("incident_write", 120, 600))],
)
def update(
    incident_id: str,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INCIDENTS_MANAGE)),
):
    incident = get_owned_or_404(db, Incident, incident_id, ctx, "Incident")
    return update_incident(db, ctx, incident, payload)


@router.post(
    "/{incident_id}/notes",
    response_model=NoteResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("incident_write", 120, 600))],
)
def create_note(
    incident_id: str,
    payload: NoteCreate,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INCIDENTS_READ)),
):
    incident = get_owned_or_404(db, Incident, incident_id, ctx, "Incident")
    return add_note(db, incident.id, ctx.user_id, payload.content)
