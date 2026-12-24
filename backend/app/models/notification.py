"""In-app notifications and their emails (Phase 5.1). One row per person."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint("email_status IN ('none', 'pending', 'sent', 'failed', 'skipped')",
                        name="ck_notifications_email_status"),
        Index("ix_notifications_reader", "organization_id", "user_id", "updated_at"),
        Index("ix_notifications_email", "email_status", "email_next_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                                       nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str | None] = mapped_column(String(10), nullable=True)
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    # Repeats of the same thing are counted on one unread row.
    group_key: Mapped[str] = mapped_column(String(120), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The email line never contains names, addresses or text typed by people.
    email_text: Mapped[str] = mapped_column(String(200), nullable=False)
    email_status: Mapped[str] = mapped_column(String(10), nullable=False, default="none")
    email_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    email_next_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    emailed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class NotificationSetting(Base):
    """Which kinds a person does not want by email, per organization. No row: all are on."""

    __tablename__ = "notification_settings"
    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_notification_settings_person"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                                       nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    email_off: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON list of kinds
