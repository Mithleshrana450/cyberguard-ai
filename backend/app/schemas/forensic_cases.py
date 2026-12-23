import uuid
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field, StringConstraints

from app.models.forensics import CaseStatus
from app.schemas.forensics import ForensicsRecordResponse


# Always marked as UTC, also when the database (SQLite) returns times without a zone.
Moment = Annotated[datetime, AfterValidator(
    lambda v: v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc))]


def _text(max_length: int):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=max_length)]


Title, Reason, Note = _text(200), _text(1000), _text(5000)


class CaseCreate(BaseModel):
    title: Title
    description: str = Field(default="", max_length=5000)
    lead_user_id: uuid.UUID | None = None  # default: the creator
    incident_id: uuid.UUID | None = None


class CaseUpdate(BaseModel):
    """Only the fields sent are changed. incident_id may be null to remove the link."""
    title: Title | None = None
    description: str | None = Field(default=None, max_length=5000)
    status: Literal["open", "on_hold"] | None = None
    lead_user_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


class CaseClose(BaseModel):
    summary: Note


class CaseReopen(BaseModel):
    reason: Reason


class MemberAdd(BaseModel):
    user_id: uuid.UUID


class EvidenceFromRecord(BaseModel):
    record_id: uuid.UUID
    source: _text(300)
    collected_by: _text(200)
    collected_at: Moment
    description: str = Field(default="", max_length=2000)


class CustodyTransfer(BaseModel):
    to_user_id: uuid.UUID
    reason: Reason


class NoteCreate(BaseModel):
    content: Note
    event_time: Moment | None = None


class Person(BaseModel):
    user_id: uuid.UUID
    name: str
    email: str


class Assignee(Person):
    role: str


class CaseSummary(BaseModel):
    id: uuid.UUID
    number: int
    title: str
    status: CaseStatus
    lead: Person
    evidence_count: int
    created_at: Moment
    updated_at: Moment
    closed_at: Moment | None


class EvidenceOut(BaseModel):
    id: uuid.UUID
    number: int
    description: str
    source: str
    collected_by: str
    collected_at: Moment
    custodian: Person
    added_by: Person
    added_at: Moment
    record: ForensicsRecordResponse


class IncidentRef(BaseModel):
    id: uuid.UUID
    title: str


class TimelineItem(BaseModel):
    time: Moment
    kind: Literal["log", "note", "event"]
    actor: str
    action: str | None = None
    evidence_number: int | None = None
    text: str = ""


class CaseDetail(CaseSummary):
    description: str
    closing_summary: str
    incident: IncidentRef | None
    members: list[Person]
    evidence: list[EvidenceOut]
    timeline: list[TimelineItem]
    timeline_truncated: bool
    can_write: bool
    can_manage: bool


class CustodyEntryOut(BaseModel):
    seq: int
    occurred_at: Moment
    actor: str
    action: str
    evidence_number: int | None
    details: dict
    prev_hash: str
    entry_hash: str


class CustodyPage(BaseModel):
    total: int
    entries: list[CustodyEntryOut]


class CustodyVerification(BaseModel):
    ok: bool
    entries: int
    head: str
    problems: list[str]


class EvidenceIntegrity(BaseModel):
    is_match: bool
    expected_sha256: str
    uploaded_sha256: str
