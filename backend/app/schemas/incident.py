import uuid
from typing import Literal

from pydantic import BaseModel, Field

from app.models.incident import ActionStatus, IncidentSeverity, IncidentStatus, TaskStatus
from app.schemas.forensic_cases import Moment, Person, _text

LinkKind = Literal["alert", "device", "vulnerability", "phishing", "case"]


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1, max_length=10000)
    severity: IncidentSeverity
    source_type: str | None = Field(default=None, max_length=64)
    source_id: str | None = Field(default=None, max_length=64)


class IncidentUpdate(BaseModel):
    """Only the fields sent are changed. assigned_to and due_at may be null to clear them."""
    status: IncidentStatus | None = None
    assigned_to: uuid.UUID | None = None
    severity: IncidentSeverity | None = None
    due_at: Moment | None = None


class NoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class NoteResponse(BaseModel):
    id: uuid.UUID
    author_id: uuid.UUID
    content: str
    created_at: Moment

    model_config = {"from_attributes": True}


class CloseRequest(BaseModel):
    root_cause: _text(5000)
    summary: _text(5000)
    lessons_learned: str = Field(default="", max_length=5000)


class CloseRejection(BaseModel):
    reason: _text(1000)


class TaskCreate(BaseModel):
    title: _text(200)
    details: str = Field(default="", max_length=2000)
    assigned_to: uuid.UUID | None = None


class TaskUpdate(BaseModel):
    status: TaskStatus | None = None
    skip_reason: str = Field(default="", max_length=1000)  # needed when skipping
    assigned_to: uuid.UUID | None = None


class PlaybookApply(BaseModel):
    playbook: str = Field(min_length=1, max_length=64)  # built-in key or the id of an own playbook


class PlaybookStep(BaseModel):
    title: _text(200)
    details: str = Field(default="", max_length=2000)


class PlaybookWrite(BaseModel):
    name: _text(120)
    description: str = Field(default="", max_length=1000)
    steps: list[PlaybookStep] = Field(min_length=1, max_length=50)


class PlaybookOut(BaseModel):
    id: str
    built_in: bool
    name: str
    description: str
    steps: list[PlaybookStep]


ActionKind = Literal["revoke_device", "revoke_key", "suspend_member", "add_indicator",
                     "firewall_block", "isolate_device", "reset_password", "other"]


class ActionCreate(BaseModel):
    kind: ActionKind
    target_id: uuid.UUID | None = None  # device, ingest key or member
    target: str = Field(default="", max_length=2048)  # indicator value, or what to do for manual actions
    reason: _text(1000)


class ActionReject(BaseModel):
    reason: _text(1000)


class ActionFinish(BaseModel):
    done: bool
    note: _text(1000)


class ActionOut(BaseModel):
    id: uuid.UUID
    kind: ActionKind
    manual: bool
    target: str | None  # null when the reader's role cannot see such records
    reason: str
    status: ActionStatus
    result: str
    requested_by: Person
    requested_at: Moment
    decided_by: Person | None
    decided_at: Moment | None
    finished_by: Person | None
    finished_at: Moment | None
    can_approve: bool
    can_reject: bool
    can_withdraw: bool
    can_finish: bool


class LinkCreate(BaseModel):
    kind: LinkKind
    target_id: uuid.UUID


class LinkOption(BaseModel):
    id: uuid.UUID
    label: str


class LinkOut(BaseModel):
    kind: LinkKind
    target_id: uuid.UUID
    label: str
    deleted: bool = False
    removable: bool = True


class TaskOut(BaseModel):
    id: uuid.UUID
    title: str
    details: str
    playbook: str
    status: TaskStatus
    skip_reason: str
    assignee: Person | None
    finished_by: Person | None
    finished_at: Moment | None


class TimelineEntry(BaseModel):
    time: Moment
    kind: Literal["event", "note"]
    actor: Person
    action: str
    text: str


class IncidentListItem(BaseModel):
    id: uuid.UUID
    title: str
    status: IncidentStatus
    severity: IncidentSeverity
    assigned_to: uuid.UUID | None
    assignee: Person | None
    created_at: Moment
    due_at: Moment | None
    overdue: bool
    open_tasks: int
    awaiting_approval: bool


class PendingClose(BaseModel):
    requested_by: Person
    requested_at: Moment
    can_decide: bool


class IncidentResponse(IncidentListItem):
    created_by: uuid.UUID
    reporter: Person
    description: str
    source_type: str | None
    source_id: str | None
    updated_at: Moment
    closed_at: Moment | None
    root_cause: str
    closing_summary: str
    lessons_learned: str
    pending_close: PendingClose | None
    close_needs_approval: bool
    next_statuses: list[IncidentStatus]
    tasks: list[TaskOut]
    links: list[LinkOut]
    actions: list[ActionOut]
    two_person_actions: bool
    hidden_links: int
    notes: list[NoteResponse]
    timeline: list[TimelineEntry]
