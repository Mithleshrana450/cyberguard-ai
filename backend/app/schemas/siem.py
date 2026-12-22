import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.models.security_event import AlertSeverity, AlertType
from app.models.siem import SiemAlertStatus


class LoginEventResponse(BaseModel):
    id: uuid.UUID
    email_attempted: str
    ip_address: str
    success: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class SecurityAlertResponse(BaseModel):
    id: uuid.UUID
    alert_type: AlertType
    severity: AlertSeverity
    title: str
    description: str
    source_ip: str
    is_resolved: bool
    created_at: datetime

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------- Phase 4.3

class IngestRequest(BaseModel):
    format: Literal["json", "linux_auth", "windows_security", "cloudtrail"] = "json"
    source: str = Field("", max_length=120)
    events: list[Any] = Field(..., min_length=1, max_length=5000)


class IngestResult(BaseModel):
    accepted: int
    rejected: int
    errors: list[dict]
    alerts_created: int
    alerts_updated: int


class IngestKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)


class IngestKeyResponse(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None

    model_config = {"from_attributes": True}


class IngestKeyCreated(IngestKeyResponse):
    key: str  # shown exactly once


class SiemEventResponse(BaseModel):
    id: uuid.UUID
    event_time: datetime
    received_at: datetime
    source: str
    source_type: str
    category: str
    action: str
    outcome: str
    severity: str
    user_name: str | None
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None = None
    protocol: str | None = None
    host: str | None
    domain: str | None
    file_hash: str | None
    message: str
    is_demo: bool

    model_config = {"from_attributes": True}


class SiemEventDetail(SiemEventResponse):
    raw: str


class SiemEventList(BaseModel):
    items: list[SiemEventResponse]
    total: int


class SiemAlertResponse(BaseModel):
    id: uuid.UUID
    rule_id: str
    rule_name: str = ""
    mitre: str = ""
    title: str
    description: str
    severity: str
    status: SiemAlertStatus
    group_label: str
    event_count: int
    src_ip: str | None
    user_name: str | None
    host: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    status_note: str
    resolved_at: datetime | None
    incident_id: uuid.UUID | None
    is_demo: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class SiemAlertDetail(SiemAlertResponse):
    events: list[SiemEventDetail] = []


class SiemAlertList(BaseModel):
    items: list[SiemAlertResponse]
    total: int


class AlertStatusChange(BaseModel):
    status: SiemAlertStatus
    note: str = Field("", max_length=4000)


class RuleResponse(BaseModel):
    id: str
    name: str
    description: str
    type: str
    severity: str
    mitre: str
    enabled: bool
    alerts_7d: int


class RuleToggle(BaseModel):
    enabled: bool


class SiemOverview(BaseModel):
    events_24h: int
    events_24h_by_category: dict[str, int]
    open_alerts_by_severity: dict[str, int]
    active_sources: int
    has_demo_data: bool
    demo_allowed: bool
    events_today: int
    events_per_day_limit: int | None
    retention_days: int | None

    @field_validator("events_24h_by_category", "open_alerts_by_severity", mode="before")
    @classmethod
    def _keys_to_str(cls, v):
        return {str(getattr(k, "value", k)): n for k, n in (v or {}).items()}
