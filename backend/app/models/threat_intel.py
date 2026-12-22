import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class LookupType(str, enum.Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"


class Verdict(str, enum.Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"  # not previously analyzed by any vendor


class ThreatLookup(Base):
    __tablename__ = "threat_lookups"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    lookup_type: Mapped[LookupType] = mapped_column(
        Enum(LookupType, values_callable=lambda e: [x.value for x in e]), nullable=False
    )
    query_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    verdict: Mapped[Verdict] = mapped_column(
        Enum(Verdict, values_callable=lambda e: [x.value for x in e]), nullable=False
    )
    malicious_count: Mapped[int] = mapped_column(Integer, default=0)
    suspicious_count: Mapped[int] = mapped_column(Integer, default=0)
    total_engines: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    # Phase 4.4: combined multi-provider result.
    score: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    confidence: Mapped[str] = mapped_column(String(10), default="", server_default="", nullable=False)
    providers: Mapped[str] = mapped_column(Text, default="[]", server_default="[]", nullable=False)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Ioc(Base):
    """An organization's indicator of compromise (Phase 4.4).

    verdict `clean` means allowlisted: it never raises SIEM alerts. Indicators
    with source `manual`/`import` carry an analyst verdict that later lookups do
    not overwrite (they still refresh score and provider data).
    """

    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("organization_id", "value_key", name="uq_iocs_org_value"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ioc_type: Mapped[LookupType] = mapped_column(
        Enum(LookupType, values_callable=lambda e: [x.value for x in e], native_enum=False, length=10),
        nullable=False,
    )
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    value_key: Mapped[str] = mapped_column(String(64), nullable=False)  # sha256(type:value), for the unique index
    verdict: Mapped[Verdict] = mapped_column(
        Enum(Verdict, values_callable=lambda e: [x.value for x in e], native_enum=False, length=12),
        nullable=False, index=True,
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    confidence: Mapped[str] = mapped_column(String(10), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(20), nullable=False, default="manual")
    tags: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    on_watchlist: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_lookup_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("threat_lookups.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

