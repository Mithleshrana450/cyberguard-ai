import json
import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.models.threat_intel import LookupType, Verdict


class LookupRequest(BaseModel):
    lookup_type: LookupType
    value: str = Field(..., max_length=2048)


class ProviderResultOut(BaseModel):
    provider: str
    status: str
    verdict: str = "unknown"
    score: int = 0
    summary: str = ""
    reference: str = ""
    details: dict = {}


class LookupResponse(BaseModel):
    id: uuid.UUID
    lookup_type: LookupType
    query_value: str
    verdict: Verdict
    malicious_count: int
    suspicious_count: int
    total_engines: int
    summary: str
    score: int = 0
    confidence: str = ""
    providers: list[ProviderResultOut] = []
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("providers", mode="before")
    @classmethod
    def _parse(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v or "[]")
            except ValueError:
                return []
        return v or []


class ProviderStatus(BaseModel):
    id: str
    name: str
    configured: bool
    types: list[str]
    env_var: str
    signup_url: str


class IocCreate(BaseModel):
    value: str = Field(..., min_length=1, max_length=2048)
    ioc_type: str | None = Field(None, pattern="^(auto|ip|domain|url|hash)$")
    verdict: Verdict = Verdict.MALICIOUS
    tags: str = Field("", max_length=500)
    description: str = Field("", max_length=4000)
    on_watchlist: bool = False
    expires_in_days: int | None = Field(None, ge=0, le=3650)  # None = default per type, 0 = never


class IocUpdate(BaseModel):
    verdict: Verdict | None = None
    tags: str | None = Field(None, max_length=500)
    description: str | None = Field(None, max_length=4000)
    on_watchlist: bool | None = None
    expires_in_days: int | None = Field(None, ge=0, le=3650)


class IocImport(BaseModel):
    text: str = Field(..., min_length=1, max_length=500_000)
    ioc_type: str | None = Field(None, pattern="^(auto|ip|domain|url|hash)$")
    verdict: Verdict = Verdict.MALICIOUS
    tags: str = Field("", max_length=500)
    description: str = Field("", max_length=4000)
    on_watchlist: bool = False
    expires_in_days: int | None = Field(None, ge=0, le=3650)


class IocImportResult(BaseModel):
    created: int
    updated: int
    invalid: int
    errors: list[dict]


class IocResponse(BaseModel):
    id: uuid.UUID
    ioc_type: LookupType
    value: str
    verdict: Verdict
    score: int
    confidence: str
    source: str
    tags: list[str] = []
    description: str
    on_watchlist: bool
    expires_at: datetime | None
    expired: bool = False
    hit_count: int
    last_hit_at: datetime | None
    last_checked_at: datetime | None
    last_lookup_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime | None

    model_config = {"from_attributes": True}

    @field_validator("tags", mode="before")
    @classmethod
    def _split(cls, v):
        if isinstance(v, str):
            return [t for t in v.split(",") if t]
        return v or []


class IocList(BaseModel):
    items: list[IocResponse]
    total: int


class IocSummary(BaseModel):
    total: int
    by_verdict: dict[str, int]
    watchlist: int
    expired: int
    hits_7d: int
    limit: int | None
