"""
Network monitoring models.

* NetworkScan / NetworkHost - host discovery. Since Phase 4.6 a scan is normally
  a job for an enrolled *collector* (an endpoint agent inside the customer's
  network): created as `pending`, claimed by the collector (`running`), then
  completed with the hosts it found. The old server-side sweep still exists
  behind ALLOW_SERVER_SIDE_NETWORK_SCAN for self-hosted installs.
* NetworkMonitor        - a recurring check run by a collector: ICMP ping, TCP
  connect or SNMP v2c interface polling. Holds the current state.
* NetworkMonitorResult  - one check result (history; purged by plan retention).
* NetworkInterface      - interfaces of an SNMP-polled device (latest values).
* NetworkInterfaceSample- bandwidth history of an interface.
* TelemetrySource       - a firewall/router allowed to send syslog or NetFlow/IPFIX
  to a collector (Phase 4.6b). Syslog lines become SIEM events.
* NetworkFlowBucket     - five-minute traffic totals per flow exporter, by direction.
* NetworkFlowRecord     - the top conversations of each bucket.

Every value comes from a collector: nothing here is estimated or generated.
SNMP community strings are never stored here; they stay on the collector.
"""

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (BigInteger, Boolean, DateTime, Enum, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NetworkScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class NetworkScan(Base):
    __tablename__ = "network_scans"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    target_range: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[NetworkScanStatus] = mapped_column(
        Enum(NetworkScanStatus, values_callable=lambda e: [x.value for x in e]), nullable=False
    )
    hosts_scanned: Mapped[int] = mapped_column(Integer, default=0)
    hosts_up: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    # Phase 4.6: discovery run by a collector inside the customer's network.
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("endpoint_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    hosts: Mapped[list["NetworkHost"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class NetworkHost(Base):
    __tablename__ = "network_hosts"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("network_scans.id"), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    is_up: Mapped[bool] = mapped_column(Boolean, nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # JSON-encoded list of open port numbers - kept as text since the
    # count varies per host and doesn't need to be queried individually.
    open_ports_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    scan: Mapped["NetworkScan"] = relationship(back_populates="hosts")


class NetworkMonitor(Base):
    __tablename__ = "network_monitors"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("endpoint_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    check_type: Mapped[str] = mapped_column(String(10), nullable=False)  # icmp | tcp | snmp
    target: Mapped[str] = mapped_column(String(253), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snmp_profile: Mapped[str | None] = mapped_column(String(40), nullable=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    timeout_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=2000)
    failure_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    latency_warn_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # current state
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending")  # pending|up|degraded|down
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_change_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_loss_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    down_alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # SNMP system group (snmp monitors only)
    sys_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sys_descr: Mapped[str | None] = mapped_column(String(500), nullable=True)
    sys_uptime_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class NetworkMonitorResult(Base):
    __tablename__ = "network_monitor_results"
    __table_args__ = (Index("ix_network_monitor_results_monitor_time", "monitor_id", "checked_at"),)

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    monitor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("network_monitors.id", ondelete="CASCADE"), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ok: Mapped[bool] = mapped_column(Boolean, nullable=False)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    loss_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)


class NetworkInterface(Base):
    __tablename__ = "network_interfaces"
    __table_args__ = (UniqueConstraint("monitor_id", "if_index", name="uq_network_interfaces_monitor_index"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    monitor_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("network_monitors.id", ondelete="CASCADE"), nullable=False, index=True)
    if_index: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    alias: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    admin_status: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    oper_status: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    speed_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    in_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    out_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    in_errors_per_min: Mapped[float | None] = mapped_column(Float, nullable=True)
    out_errors_per_min: Mapped[float | None] = mapped_column(Float, nullable=True)
    alert_on_down: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    down_alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_change_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class NetworkInterfaceSample(Base):
    __tablename__ = "network_interface_samples"
    __table_args__ = (Index("ix_network_interface_samples_iface_time", "interface_id", "checked_at"),)

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    interface_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("network_interfaces.id", ondelete="CASCADE"), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    in_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    out_bps: Mapped[float | None] = mapped_column(Float, nullable=True)


# --------------------------------------------------------------------------
# Phase 4.6b: firewall syslog and NetFlow/IPFIX received by collectors
# --------------------------------------------------------------------------

class TelemetrySource(Base):
    """A device allowed to send syslog or flow records to a collector.

    The collector accepts packets only from `address` (a private IP or CIDR);
    everything else is dropped before parsing. `kind` is 'syslog' or 'flow'.
    """

    __tablename__ = "network_telemetry_sources"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("endpoint_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    address: Mapped[str] = mapped_column(String(64), nullable=False)
    syslog_format: Mapped[str] = mapped_column(String(20), nullable=False, default="auto")
    outbound_alert_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    received_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    dropped_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    sampling_interval: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class NetworkFlowBucket(Base):
    """Five-minute traffic totals for one flow exporter, by direction."""

    __tablename__ = "network_flow_buckets"
    __table_args__ = (
        UniqueConstraint("source_id", "bucket_start", name="uq_network_flow_buckets_source_start"),
        Index("ix_network_flow_buckets_org_start", "organization_id", "bucket_start"),
    )

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("network_telemetry_sources.id", ondelete="CASCADE"), nullable=False)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    bytes_in: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_internal: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_external: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    packets: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    flows: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    conversations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sampling_interval: Mapped[int | None] = mapped_column(Integer, nullable=True)


class NetworkFlowRecord(Base):
    """One of the top conversations (by bytes) of a five-minute bucket."""

    __tablename__ = "network_flow_records"
    __table_args__ = (
        Index("ix_network_flow_records_source_start", "source_id", "bucket_start"),
        Index("ix_network_flow_records_org_start", "organization_id", "bucket_start"),
    )

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("network_telemetry_sources.id", ondelete="CASCADE"), nullable=False)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    direction: Mapped[str] = mapped_column(String(10), nullable=False)
    bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    packets: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
