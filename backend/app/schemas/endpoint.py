"""Schemas for endpoint monitoring (Phase 4.5). Agent payloads are strictly bounded."""

import ipaddress
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _utc(v):
    """Stored timestamps are UTC; some databases (SQLite) return them without a zone."""
    return v.replace(tzinfo=timezone.utc) if isinstance(v, datetime) and v.tzinfo is None else v


# ---------------------------------------------------------------- agent → server

class EnrollRequest(BaseModel):
    token: str = Field(..., min_length=10, max_length=200)
    hostname: str = Field(..., min_length=1, max_length=255)
    machine_key: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    platform: Literal["windows", "linux", "macos", "other"] = "other"
    os_name: str = Field("", max_length=120)
    os_version: str = Field("", max_length=120)
    arch: str = Field("", max_length=30)
    agent_version: str = Field("", max_length=30)


class EnrollResponse(BaseModel):
    device_id: uuid.UUID
    credential: str
    heartbeat_interval: int
    re_enrolled: bool


class DiskInfo(BaseModel):
    mount: str = Field(..., max_length=255)
    total_gb: float = Field(..., ge=0, le=1_000_000)
    used_percent: float = Field(..., ge=0, le=100)


class LogSourceStatus(BaseModel):
    name: str = Field(..., max_length=60)
    status: Literal["ok", "unavailable", "denied", "disabled", "error"]
    detail: str = Field("", max_length=300)


class HeartbeatRequest(BaseModel):
    agent_version: str = Field("", max_length=30)
    cpu_percent: float | None = Field(None, ge=0, le=100)
    memory_percent: float | None = Field(None, ge=0, le=100)
    cpu_count: int | None = Field(None, ge=1, le=4096)
    memory_total_mb: int | None = Field(None, ge=0, le=100_000_000)
    uptime_seconds: int | None = Field(None, ge=0, le=10 ** 10)
    ip_addresses: list[str] | None = Field(None, max_length=64)
    disks: list[DiskInfo] | None = Field(None, max_length=32)
    log_sources: list[LogSourceStatus] | None = Field(None, max_length=10)

    @field_validator("ip_addresses")
    @classmethod
    def _ips(cls, v):
        if v is None:
            return v
        out = []
        for raw in v:
            try:
                out.append(str(ipaddress.ip_address(str(raw).split("%", 1)[0].strip())))
            except ValueError:
                continue
        return list(dict.fromkeys(out))[:32]


class HeartbeatResponse(BaseModel):
    heartbeat_interval: int
    inventory_due: bool
    server_time: datetime
    collector: bool = False  # Phase 4.6: the agent should also run network checks


class SoftwareItem(BaseModel):
    name: str = Field(..., max_length=500)
    version: str = Field("", max_length=200)
    publisher: str = Field("", max_length=500)


class InventoryRequest(BaseModel):
    hostname: str = Field("", max_length=255)
    os_name: str = Field("", max_length=120)
    os_version: str = Field("", max_length=120)
    arch: str = Field("", max_length=30)
    cpu_count: int | None = Field(None, ge=1, le=4096)
    memory_total_mb: int | None = Field(None, ge=0, le=100_000_000)
    software: list[SoftwareItem] = Field(default_factory=list, max_length=10_000)


class AgentEventsRequest(BaseModel):
    format: Literal["linux_auth", "windows_security", "json"]
    events: list[Any] = Field(..., min_length=1, max_length=500)


# ---------------------------------------------------------------- admin

class TokenCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    expires_in_hours: int = Field(168, ge=1, le=720)
    max_uses: int | None = Field(10, ge=1, le=10_000)


class TokenResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    prefix: str
    max_uses: int | None
    uses: int
    expires_at: datetime
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None
    state: str = ""

    _tz = field_validator("expires_at", "created_at", "last_used_at", "revoked_at")(_utc)


class TokenCreated(TokenResponse):
    token: str
    download_url: str = ""


def _json_list(v):
    if isinstance(v, str):
        try:
            v = json.loads(v or "[]")
        except ValueError:
            return []
    return v or []


class DeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    hostname: str
    display_name: str
    platform: str
    os_name: str
    os_version: str
    arch: str
    agent_version: str
    enrolled_at: datetime
    last_seen_at: datetime | None
    last_ip: str | None
    heartbeat_interval: int
    ip_addresses: list[str] = []
    cpu_count: int | None
    cpu_percent: float | None
    memory_total_mb: int | None
    memory_percent: float | None
    disks: list[dict] = []
    uptime_seconds: int | None
    log_sources: list[dict] = []
    software_count: int
    inventory_at: datetime | None
    events_received: int
    last_event_at: datetime | None
    revoked_at: datetime | None
    status: str = ""

    _lists = field_validator("ip_addresses", "disks", "log_sources", mode="before")(_json_list)
    _tz = field_validator("enrolled_at", "last_seen_at", "inventory_at", "last_event_at", "revoked_at")(_utc)


class DeviceList(BaseModel):
    items: list[DeviceResponse]
    total: int


class DeviceUpdate(BaseModel):
    display_name: str | None = Field(None, max_length=120)
    heartbeat_interval: int | None = Field(None, ge=30, le=3600)


class SoftwareResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    version: str
    publisher: str


class DeviceEvent(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_time: datetime
    category: str
    action: str
    outcome: str
    severity: str
    user_name: str | None
    src_ip: str | None
    message: str

    _tz = field_validator("event_time")(_utc)


class EndpointOverview(BaseModel):
    total: int
    online: int
    offline: int
    revoked: int
    by_platform: dict[str, int]
    stale_inventory: int
    events_24h: int
    limit: int | None
    download_url: str = ""
