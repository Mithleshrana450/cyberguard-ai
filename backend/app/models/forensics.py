import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    DDL, Boolean, DateTime, Enum, ForeignKey, Integer, String, Text, UniqueConstraint, event,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.threat_intel import Verdict


class ForensicsRecord(Base):
    __tablename__ = "forensics_records"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    mime_type: Mapped[str] = mapped_column(String(255), nullable=False)
    md5_hash: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    sha1_hash: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    has_gps_data: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # JSON-encoded string of any extracted metadata (EXIF fields, etc.) -
    # kept as text rather than a rigid schema since different file types
    # yield completely different metadata shapes.
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    # Nullable: populated by cross-checking sha256_hash against Module 5's
    # threat-intel hash lookup, reusing the SAME Postgres enum type that
    # migration d4e8b25c9a16 already created - no duplicate type needed.
    # Null means "no threat-intel check was performed" (e.g. VirusTotal
    # not configured), distinct from an actual 'unknown' verdict.
    threat_verdict: Mapped[Verdict | None] = mapped_column(
        Enum(Verdict, values_callable=lambda e: [x.value for x in e], name="verdict"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )


# --------------------------------------------------------------------------
# Investigations (Phase 4.8a)
# --------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CaseStatus(str, enum.Enum):
    OPEN = "open"
    ON_HOLD = "on_hold"
    CLOSED = "closed"


class ForensicCase(Base):
    __tablename__ = "forensic_cases"
    __table_args__ = (UniqueConstraint("organization_id", "number", name="uq_forensic_case_org_number"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[CaseStatus] = mapped_column(
        Enum(CaseStatus, native_enum=False, length=16, values_callable=lambda e: [x.value for x in e]),
        nullable=False, default=CaseStatus.OPEN,
    )
    lead_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closing_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Length and last hash of the custody log. Kept here so that removing the
    # newest entries is noticed; this row is also the lock for adding entries.
    custody_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    custody_head: Mapped[str] = mapped_column(String(64), nullable=False, default="0" * 64)


class ForensicCaseMember(Base):
    __tablename__ = "forensic_case_members"
    __table_args__ = (UniqueConstraint("case_id", "user_id", name="uq_forensic_case_member"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_cases.id"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ForensicEvidence(Base):
    """A forensics record placed in a case. Its details never change; corrections are notes."""

    __tablename__ = "forensic_evidence"
    __table_args__ = (UniqueConstraint("case_id", "number", name="uq_forensic_evidence_case_number"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_cases.id"), nullable=False)
    # A record belongs to one case at most.
    record_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensics_records.id"), nullable=False, unique=True)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source: Mapped[str] = mapped_column(String(300), nullable=False)
    collected_by: Mapped[str] = mapped_column(String(200), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    custodian_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    added_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ForensicNote(Base):
    """A note, or a dated event of the investigation. Append-only."""

    __tablename__ = "forensic_notes"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_cases.id"), nullable=False, index=True)
    author_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    # When the described event happened; null for a plain note.
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class CustodyEntry(Base):
    """One link of a case's custody log. See services/custody_log.py. Append-only."""

    __tablename__ = "forensic_custody_log"
    __table_args__ = (UniqueConstraint("case_id", "seq", name="uq_forensic_custody_case_seq"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_cases.id"), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("forensic_evidence.id"), nullable=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    actor: Mapped[str] = mapped_column(String(600), nullable=False)  # name and email at that time
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)


# The database refuses to change or delete these rows. Production gets the same
# triggers from migration s4f9b3d1e6a8; these cover databases made with create_all.
APPEND_ONLY_TABLES = ("forensic_custody_log", "forensic_notes")
for _model in (CustodyEntry, ForensicNote):
    _t = _model.__tablename__
    for _op in ("UPDATE", "DELETE"):
        event.listen(_model.__table__, "after_create", DDL(
            f"CREATE TRIGGER {_t}_no_{_op.lower()} BEFORE {_op} ON {_t} "
            f"BEGIN SELECT RAISE(ABORT, '{_t} is append-only'); END"
        ).execute_if(dialect="sqlite"))
