import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.network import NetworkScanStatus

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _utc(v):
    """Stored timestamps are UTC; some databases (SQLite) return them without a zone."""
    return v.replace(tzinfo=timezone.utc) if isinstance(v, datetime) and v.tzinfo is None else v


def _trunc(limit: int):
    """Device-reported text is cleaned and shortened, not rejected (sysDescr can be long)."""
    def inner(v):
        return None if v is None else _CONTROL.sub(" ", str(v)).strip()[:limit]
    return inner


# ---------------------------------------------------------------- discovery

class NetworkScanRequest(BaseModel):
    target_range: str = Field(max_length=64)
    # Phase 4.6: run the discovery from a collector inside your network.
    collector_id: uuid.UUID | None = None
    confirm_authorized: bool = False


class NetworkHostResponse(BaseModel):
    id: uuid.UUID
    ip_address: str
    is_up: bool
    hostname: str | None
    open_ports_json: str

    model_config = {"from_attributes": True}


class NetworkScanResponse(BaseModel):
    id: uuid.UUID
    target_range: str
    status: NetworkScanStatus
    hosts_scanned: int
    hosts_up: int
    error_message: str | None
    created_at: datetime
    collector_id: uuid.UUID | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    hosts: list[NetworkHostResponse]

    model_config = {"from_attributes": True}
    _tz = field_validator("created_at", "started_at", "completed_at")(_utc)


class NetworkScanListItem(BaseModel):
    id: uuid.UUID
    target_range: str
    status: NetworkScanStatus
    hosts_scanned: int
    hosts_up: int
    created_at: datetime
    collector_id: uuid.UUID | None = None
    error_message: str | None = None

    model_config = {"from_attributes": True}
    _tz = field_validator("created_at")(_utc)


# ---------------------------------------------------------------- collectors & monitors (admin)

class CollectorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    hostname: str
    display_name: str | None
    platform: str
    agent_version: str | None
    collector_enabled: bool
    last_seen_at: datetime | None
    status: str = ""
    monitors: int = 0

    _tz = field_validator("last_seen_at")(_utc)


class CollectorUpdate(BaseModel):
    collector_enabled: bool


CheckType = Literal["icmp", "tcp", "snmp"]


class MonitorCreate(BaseModel):
    name: str = Field("", max_length=120)
    check_type: CheckType
    target: str = Field(min_length=1, max_length=255)
    port: int | None = Field(None, ge=1, le=65535)
    collector_id: uuid.UUID
    snmp_profile: str | None = Field(None, max_length=40)
    interval_seconds: int | None = Field(None, ge=30, le=3600)
    timeout_ms: int = Field(2000, ge=200, le=10000)
    failure_threshold: int = Field(3, ge=1, le=10)
    latency_warn_ms: int | None = Field(None, ge=1, le=60000)
    enabled: bool = True


class MonitorUpdate(BaseModel):
    name: str | None = Field(None, max_length=120)
    target: str | None = Field(None, min_length=1, max_length=255)
    port: int | None = Field(None, ge=1, le=65535)
    collector_id: uuid.UUID | None = None
    snmp_profile: str | None = Field(None, max_length=40)
    interval_seconds: int | None = Field(None, ge=30, le=3600)
    timeout_ms: int | None = Field(None, ge=200, le=10000)
    failure_threshold: int | None = Field(None, ge=1, le=10)
    latency_warn_ms: int | None = Field(None, ge=1, le=60000)
    enabled: bool | None = None


class MonitorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    check_type: str
    target: str
    port: int | None
    collector_id: uuid.UUID | None
    collector_name: str | None = None
    snmp_profile: str | None
    interval_seconds: int
    timeout_ms: int
    failure_threshold: int
    latency_warn_ms: int | None
    enabled: bool
    status: str
    last_check_at: datetime | None
    last_change_at: datetime | None
    last_latency_ms: float | None
    last_loss_pct: float | None
    last_error: str | None
    consecutive_failures: int
    sys_name: str | None
    sys_descr: str | None
    sys_uptime_seconds: int | None
    created_at: datetime

    _tz = field_validator("last_check_at", "last_change_at", "created_at")(_utc)


class HistoryPoint(BaseModel):
    at: datetime
    checks: int
    failures: int
    latency_ms: float | None
    max_latency_ms: float | None
    loss_pct: float | None


class MonitorHistory(BaseModel):
    hours: int
    checks: int
    uptime_pct: float | None
    avg_latency_ms: float | None
    points: list[HistoryPoint]


class InterfaceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    if_index: int
    name: str
    alias: str
    admin_status: str
    oper_status: str
    speed_bps: int | None
    in_bps: float | None
    out_bps: float | None
    in_errors_per_min: float | None
    out_errors_per_min: float | None
    alert_on_down: bool
    last_change_at: datetime | None
    updated_at: datetime

    _tz = field_validator("last_change_at", "updated_at")(_utc)


class InterfaceUpdate(BaseModel):
    alert_on_down: bool


class SamplePoint(BaseModel):
    at: datetime
    in_bps: float | None
    out_bps: float | None


class InterfaceSamples(BaseModel):
    hours: int
    points: list[SamplePoint]


class NetworkOverview(BaseModel):
    monitors: int
    by_status: dict[str, int]
    collectors: int
    collectors_online: int
    interfaces_down: int
    limit: int | None
    retention_days: int | None
    server_side_scan: bool


# ---------------------------------------------------------------- agent (collector) payloads

IfStatus = Literal["up", "down", "testing", "unknown", "dormant", "notPresent", "lowerLayerDown"]


class SnmpInterface(BaseModel):
    index: int = Field(ge=1, le=2_147_483_647)
    name: str | None = None
    alias: str | None = None
    admin_status: IfStatus = "unknown"
    oper_status: IfStatus = "unknown"
    speed_bps: int | None = Field(None, ge=0, le=10**15)
    in_bps: float | None = Field(None, ge=0, le=10**15)
    out_bps: float | None = Field(None, ge=0, le=10**15)
    in_errors_per_min: float | None = Field(None, ge=0, le=10**12)
    out_errors_per_min: float | None = Field(None, ge=0, le=10**12)

    _text = field_validator("name", "alias", mode="before")(_trunc(255))


class SnmpData(BaseModel):
    sys_name: str | None = None
    sys_descr: str | None = None
    sys_uptime_seconds: int | None = Field(None, ge=0, le=10**12)
    interfaces: list[SnmpInterface] = Field(default_factory=list, max_length=512)

    _name = field_validator("sys_name", mode="before")(_trunc(255))
    _descr = field_validator("sys_descr", mode="before")(_trunc(500))


class AgentResult(BaseModel):
    monitor_id: uuid.UUID
    checked_at: datetime
    ok: bool
    latency_ms: float | None = Field(None, ge=0, le=600_000)
    loss_pct: float | None = Field(None, ge=0, le=100)
    error: str | None = None
    snmp: SnmpData | None = None

    _err = field_validator("error", mode="before")(_trunc(300))

    @field_validator("checked_at")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


class AgentResultsRequest(BaseModel):
    results: list[AgentResult] = Field(min_length=1, max_length=500)


class DiscoveredHost(BaseModel):
    ip: str
    open_ports: list[int] = Field(default_factory=list, max_length=64)
    hostname: str | None = None

    _host = field_validator("hostname", mode="before")(_trunc(255))

    @field_validator("ip")
    @classmethod
    def _ipv4(cls, v: str) -> str:
        return str(ipaddress.IPv4Address(v.strip()))

    @field_validator("open_ports")
    @classmethod
    def _ports(cls, v: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in v):
            raise ValueError("ports must be 1-65535")
        return v


class AgentDiscoveryRequest(BaseModel):
    job_id: uuid.UUID
    hosts: list[DiscoveredHost] = Field(default_factory=list, max_length=256)
    error: str | None = None

    _err = field_validator("error", mode="before")(_trunc(300))
