import uuid
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field, StringConstraints

from app.schemas.forensic_cases import Moment


def _known(value: list[str]) -> list[str]:
    from app.services.alert_channels import KINDS

    if set(value) - set(KINDS):
        raise ValueError("Unknown alert kind.")
    return sorted(set(value))


Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
Url = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Kinds = Annotated[list[str], Field(min_length=1, max_length=20), AfterValidator(_known)]


class ChannelCreate(BaseModel):
    type: Literal["slack", "teams", "webhook"]
    name: Name
    url: Url
    kinds: Kinds


class ChannelUpdate(BaseModel):
    name: Name | None = None
    url: Url | None = None
    kinds: Kinds | None = None
    enabled: bool | None = None


class DeliveryOut(BaseModel):
    time: Moment
    text: str
    count: int
    status: Literal["pending", "sent", "failed", "skipped"]


class ChannelOut(BaseModel):
    id: uuid.UUID
    type: str
    name: str
    host: str
    kinds: list[str]
    enabled: bool
    last_sent_at: Moment | None
    last_error: str | None
    recent: list[DeliveryOut]


class ChannelCreated(ChannelOut):
    """The only answer, next to a new secret, that contains the signing secret."""
    secret: str | None


class KindOut(BaseModel):
    kind: str
    label: str


class ChannelList(BaseModel):
    items: list[ChannelOut]
    kinds: list[KindOut]
    max_channels: int


class SecretOut(BaseModel):
    secret: str


class TestResult(BaseModel):
    sent: bool
    detail: str
