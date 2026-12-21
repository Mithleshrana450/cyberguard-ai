import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.incident import Incident, IncidentStatus
from app.models.user import User, UserRole
from app.schemas.incident import (
    IncidentCreate,
    IncidentListItem,
    IncidentResponse,
    IncidentUpdate,
    NoteCreate,
    NoteResponse,
)
from app.services.incident_service import add_note, create_incident, get_incident_or_404, update_incident

router = APIRouter(prefix="/incidents", tags=["Incident Management"])

_ANALYST_OR_ADMIN = require_role(UserRole.ADMIN, UserRole.ANALYST)


def _assert_can_view(incident: Incident, user: User) -> None:
    """404 (not 403) for incidents the user may not see - no existence oracle."""
    if user.role in (UserRole.ADMIN, UserRole.ANALYST):
        return
    if incident.created_by != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found.")


def _parse_uuid_or_404(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found.")


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
def create(
    payload: IncidentCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)
):
    return create_incident(db, current_user.id, payload)


# SECURITY (CG-03): incidents are not yet tenant-scoped (Phase 3), so reading
# them is restricted to analyst/admin. Viewers may still REPORT an incident
# (create) and see the incidents they reported.
@router.get("", response_model=list[IncidentListItem])
def list_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    status_filter: IncidentStatus | None = None,
    limit: int = Query(100, ge=1, le=200),
):
    query = db.query(Incident)
    if current_user.role not in (UserRole.ADMIN, UserRole.ANALYST):
        query = query.filter(Incident.created_by == current_user.id)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    return query.order_by(Incident.created_at.desc()).limit(limit).all()


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)
):
    incident = get_incident_or_404(db, _parse_uuid_or_404(incident_id))
    _assert_can_view(incident, current_user)
    return incident


@router.patch("/{incident_id}", response_model=IncidentResponse)
def update(
    incident_id: str,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(_ANALYST_OR_ADMIN),
):
    return update_incident(db, _parse_uuid_or_404(incident_id), payload)


@router.post("/{incident_id}/notes", response_model=NoteResponse, status_code=status.HTTP_201_CREATED)
def create_note(
    incident_id: str,
    payload: NoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _assert_can_view(get_incident_or_404(db, _parse_uuid_or_404(incident_id)), current_user)
    return add_note(db, _parse_uuid_or_404(incident_id), current_user.id, payload.content)
