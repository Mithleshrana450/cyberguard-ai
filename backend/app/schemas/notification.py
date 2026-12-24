import uuid
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.forensic_cases import Moment


class NotificationOut(BaseModel):
    id: uuid.UUID
    kind: str
    severity: str | None
    title: str
    count: int
    page: str
    target_id: uuid.UUID | None
    time: Moment
    read: bool
    email_status: Literal["none", "pending", "sent", "failed", "skipped"]


class NotificationPage(BaseModel):
    unread: int
    more: bool
    items: list[NotificationOut]


class UnreadCount(BaseModel):
    unread: int


class MarkRead(BaseModel):
    """Without ids, all of the caller's notifications are marked as read."""
    ids: list[uuid.UUID] | None = Field(default=None, max_length=200)


class KindSetting(BaseModel):
    kind: str
    label: str
    email: bool


class NotificationSettingsOut(BaseModel):
    email_available: bool
    email_address: str
    min_severity: str
    max_emails_per_hour: int
    kinds: list[KindSetting]


class NotificationSettingsUpdate(BaseModel):
    email: dict[str, bool]

    @field_validator("email")
    @classmethod
    def _known(cls, value):
        from app.services.notifications import KINDS

        if set(value) - set(KINDS):
            raise ValueError("Unknown notification kind.")
        return value
