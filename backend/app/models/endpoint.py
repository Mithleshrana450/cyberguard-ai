"""
Endpoint monitoring models (Phase 4.5). Monitoring only: devices report
inventory, health and OS security events; the platform never sends commands.

* EnrollmentToken - created by an admin; an agent trades it once for its own
  device credential. Only a SHA-256 hash is stored; expires, has a use cap and
  can be revoked.
* Device          - one enrolled machine. Its credential is stored hashed and
  can be revoked. `machine_key` is a hash computed by the agent from the OS
  machine id (the raw id never leaves the machine), used to recognise a
  re-installed agent on the same machine.
* DeviceSoftware  - installed software reported by the agent's inventory
  (name, version, publisher), replaced on every inventory upload.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, false, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EnrollmentToken(Base):
    __tablename__ = "endpoint_enrollment_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False, unique=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    max_uses: Mapped[int | None] = mapped_column(Integer, nullable=True)
    uses: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Device(Base):
    __tablename__ = "endpoint_devices"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    platform: Mapped[str] = mapped_column(String(20), nullable=False, default="other")  # windows|linux|macos|other
    os_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    os_version: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    arch: Mapped[str] = mapped_column(String(30), nullable=False, default="")
    agent_version: Mapped[str] = mapped_column(String(30), nullable=False, default="")
    machine_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    credential_prefix: Mapped[str] = mapped_column(String(16), nullable=False, unique=True)
    credential_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    enrollment_token_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("endpoint_enrollment_tokens.id", ondelete="SET NULL"), nullable=True
    )
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    heartbeat_interval: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    # health (latest heartbeat)
    ip_addresses: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    cpu_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_total_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    memory_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    disks: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    log_sources: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    # inventory
    software_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    inventory_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    events_received: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    offline_alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Phase 4.6: the device also runs network checks (monitors, SNMP, discovery) for its organization.
    collector_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    # Phase 4.6b: UDP/TCP port for firewall syslog and UDP port for NetFlow/IPFIX on this collector.
    collector_syslog_port: Mapped[int] = mapped_column(Integer, nullable=False, default=5514, server_default=text("5514"))
    collector_flow_port: Mapped[int] = mapped_column(Integer, nullable=False, default=2055, server_default=text("2055"))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class DeviceSoftware(Base):
    __tablename__ = "endpoint_software"
    __table_args__ = (UniqueConstraint("device_id", "name", "version", name="uq_endpoint_software"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("endpoint_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    publisher: Mapped[str] = mapped_column(String(255), nullable=False, default="")
