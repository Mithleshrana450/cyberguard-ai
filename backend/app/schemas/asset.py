import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.asset import (
    AssetEnvironment,
    AssetStatus,
    AssetType,
    ChallengeStatus,
    VerificationMethod,
    VerificationStatus,
)


class AssetCreate(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    asset_type: AssetType
    identifier: str = Field(min_length=1, max_length=2048)
    environment: AssetEnvironment = AssetEnvironment.PRODUCTION
    criticality: int = Field(default=3, ge=1, le=5)
    status: AssetStatus = AssetStatus.ACTIVE
    tags: str | list[str] | None = None
    description: str = Field(default="", max_length=5000)
    department_id: uuid.UUID | None = None
    owner_user_id: uuid.UUID | None = None


class AssetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    asset_type: AssetType | None = None
    identifier: str | None = Field(default=None, min_length=1, max_length=2048)
    environment: AssetEnvironment | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    status: AssetStatus | None = None
    tags: str | list[str] | None = None
    description: str | None = Field(default=None, max_length=5000)
    department_id: uuid.UUID | None = None
    clear_department: bool = False
    owner_user_id: uuid.UUID | None = None
    clear_owner: bool = False


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    asset_type: AssetType
    identifier: str
    hostname: str | None
    environment: AssetEnvironment
    criticality: int
    status: AssetStatus
    tags: list[str]
    description: str
    department_id: uuid.UUID | None
    owner_user_id: uuid.UUID | None
    verification_status: VerificationStatus
    verification_method: VerificationMethod | None
    verified_at: datetime | None
    verification_current: bool
    scannable: bool
    risk_score: int | None
    last_scanned_at: datetime | None
    created_at: datetime
    updated_at: datetime | None


class VerificationStart(BaseModel):
    method: VerificationMethod


class ChallengeResponse(BaseModel):
    id: uuid.UUID
    method: VerificationMethod
    status: ChallengeStatus
    attempts: int
    last_error: str | None
    expires_at: datetime
    last_checked_at: datetime | None
    instructions: dict


class VerificationStateResponse(BaseModel):
    asset: AssetResponse
    challenge: ChallengeResponse | None
    verified: bool | None = None


class AssetHistoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_id: uuid.UUID | None
    event: str
    details: str
    created_at: datetime


class ImportRowResult(BaseModel):
    row: int
    identifier: str
    asset_type: str


class ImportRowError(BaseModel):
    row: int
    error: str


class ImportResult(BaseModel):
    dry_run: bool
    created: int
    rows: list[ImportRowResult]
    errors: list[ImportRowError]
