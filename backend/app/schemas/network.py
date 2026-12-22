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
    sources: int = 0
    collector_syslog_port: int = 5514
    collector_flow_port: int = 2055

    _tz = field_validator("last_seen_at")(_utc)


class CollectorUpdate(BaseModel):
    collector_enabled: bool | None = None
    syslog_port: int | None = Field(default=None, ge=1024, le=65535)
    flow_port: int | None = Field(default=None, ge=1024, le=65535)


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


# ---------------------------------------------------------------- Phase 4.6b: syslog and flow sources

SourceKind = Literal["syslog", "flow"]
FirewallFormat = Literal["auto", "netfilter", "pfsense", "fortigate", "cisco_asa"]


class SourceCreate(BaseModel):
    kind: SourceKind
    name: str | None = Field(default=None, max_length=120)
    collector_id: uuid.UUID
    address: str = Field(max_length=64)
    syslog_format: FirewallFormat | None = None
    outbound_alert_mb: int | None = Field(default=None, ge=0, le=1_000_000)


class SourceUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    collector_id: uuid.UUID | None = None
    address: str | None = Field(default=None, max_length=64)
    syslog_format: FirewallFormat | None = None
    outbound_alert_mb: int | None = Field(default=None, ge=0, le=1_000_000)
    enabled: bool | None = None


class SourceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kind: str
    name: str
    collector_id: uuid.UUID | None
    collector_name: str | None = None
    address: str
    syslog_format: str
    outbound_alert_mb: int | None
    enabled: bool
    last_received_at: datetime | None
    received_total: int
    dropped_total: int
    sampling_interval: int | None
    last_error: str | None
    created_at: datetime
    listen_port: int | None = None

    _tz = field_validator("last_received_at", "created_at")(_utc)


class TrafficPoint(BaseModel):
    at: datetime
    bytes_in: float
    bytes_out: float
    bytes_internal: float
    bytes_external: float


class TrafficTop(BaseModel):
    ip: str
    bytes: int
    flows: int
    internal: bool


class TrafficPort(BaseModel):
    port: int | None
    protocol: str
    bytes: int
    flows: int


class TrafficSummary(BaseModel):
    hours: int
    step_seconds: int
    timeline: list[TrafficPoint]
    totals: dict[str, int]
    top_sources: list[TrafficTop]
    top_destinations: list[TrafficTop]
    top_ports: list[TrafficPort]
    coverage_pct: float | None
    sampling_intervals: list[int]
    buckets: int


class FlowRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    bucket_start: datetime
    source_id: uuid.UUID
    src_ip: str
    dst_ip: str
    dst_port: int | None
    protocol: int
    direction: str
    bytes: int
    packets: int
    flows: int

    _tz = field_validator("bucket_start")(_utc)


def _ip(v: str) -> str:
    return str(ipaddress.ip_address(str(v).strip()))


class SyslogMessage(BaseModel):
    source_id: uuid.UUID
    sender: str
    line: str = Field(min_length=1, max_length=8192)

    _sender = field_validator("sender")(_ip)


class AgentSyslogRequest(BaseModel):
    messages: list[SyslogMessage] = Field(min_length=1, max_length=500)
    dropped: dict[str, int] = Field(default_factory=dict, max_length=500)


Count = Field(ge=0, le=10**15)


class FlowTotals(BaseModel):
    bytes_in: int = Count
    bytes_out: int = Count
    bytes_internal: int = Count
    bytes_external: int = Count
    packets: int = Count
    flows: int = Count
    conversations: int = Field(ge=0, le=10**9)


class FlowRecordIn(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: int = Field(ge=0, le=255)
    bytes: int = Count
    packets: int = Count
    flows: int = Field(ge=0, le=10**9)

    _ips = field_validator("src_ip", "dst_ip")(_ip)


class ExternalIp(BaseModel):
    ip: str
    bytes: int = Count
    flows: int = Field(ge=0, le=10**9)
    peers: list[str] = Field(default_factory=list, max_length=3)
    ports: list[int] = Field(default_factory=list, max_length=5)

    _ip_v = field_validator("ip")(_ip)

    @field_validator("peers")
    @classmethod
    def _peers(cls, v: list[str]) -> list[str]:
        return [_ip(p) for p in v]

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in v):
            raise ValueError("ports must be 1-65535")
        return v


class Scanner(BaseModel):
    src_ip: str
    max_ports_one_host: int = Field(ge=0, le=65535)
    max_hosts_one_port: int = Field(ge=0, le=10**7)
    target_host: str | None = None
    target_port: int | None = Field(default=None, ge=1, le=65535)
    flows: int = Field(ge=0, le=10**9)

    _src = field_validator("src_ip")(_ip)

    @field_validator("target_host")
    @classmethod
    def _target(cls, v):
        return None if v is None else _ip(v)


class Outbound(BaseModel):
    src_ip: str
    bytes: int = Count
    top_dst: str | None = None
    top_dst_bytes: int = Field(default=0, ge=0, le=10**15)

    _src = field_validator("src_ip")(_ip)

    @field_validator("top_dst")
    @classmethod
    def _dst(cls, v):
        return None if v is None else _ip(v)


class FlowBucketIn(BaseModel):
    source_id: uuid.UUID
    start: datetime
    totals: FlowTotals
    sampling_interval: int | None = Field(default=None, ge=1, le=1_000_000)
    dropped: int = Field(default=0, ge=0, le=10**12)
    records: list[FlowRecordIn] = Field(default_factory=list, max_length=100)
    external_ips: list[ExternalIp] = Field(default_factory=list, max_length=5000)
    scanners: list[Scanner] = Field(default_factory=list, max_length=50)
    outbound: list[Outbound] = Field(default_factory=list, max_length=50)


class AgentFlowsRequest(BaseModel):
    buckets: list[FlowBucketIn] = Field(min_length=1, max_length=24)
