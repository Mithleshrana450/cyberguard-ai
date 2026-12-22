import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models.job import JobKind, JobStatus, ScheduleFrequency


class JobResponse(BaseModel):
    id: uuid.UUID
    kind: JobKind
    status: JobStatus
    progress: int
    message: str
    error: str | None
    scan_id: uuid.UUID | None
    schedule_id: uuid.UUID | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    model_config = {"from_attributes": True}


class ScheduleCreate(BaseModel):
    asset_id: uuid.UUID
    target_url: str = Field(max_length=2048)
    frequency: ScheduleFrequency
    authorization_confirmed: bool = False


class ScheduleUpdate(BaseModel):
    frequency: ScheduleFrequency | None = None
    enabled: bool | None = None
    authorization_confirmed: bool = False


class ScheduleResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    target_url: str
    frequency: ScheduleFrequency
    enabled: bool
    next_run_at: datetime
    last_run_at: datetime | None
    last_job_id: uuid.UUID | None
    last_error: str | None
    created_at: datetime

    model_config = {"from_attributes": True}
