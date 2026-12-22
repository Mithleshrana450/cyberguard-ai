import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models.scan import FindingCategory, FindingSeverity, ScanStatus


class ScanRequest(BaseModel):
    target_url: str = Field(
        description="Full URL to scan, e.g. https://example.com. Its host must be covered by asset_id."
    )
    asset_id: uuid.UUID | None = Field(
        default=None, description="Verified asset of the current organization that authorizes this scan."
    )
    authorization_confirmed: bool = Field(
        default=False,
        description="The user confirms they are authorized to perform non-destructive security testing "
        "of this asset. Recorded in the audit log.",
    )


class FindingResponse(BaseModel):
    id: uuid.UUID
    category: FindingCategory
    severity: FindingSeverity
    title: str
    description: str
    recommendation: str

    model_config = {"from_attributes": True}


class ScanResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID | None = None
    target_url: str
    status: ScanStatus
    security_score: int | None
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None
    findings: list[FindingResponse]

    model_config = {"from_attributes": True}


class ScanListItem(BaseModel):
    """Lighter-weight schema for the scan history list - no findings array,
    since a list of 50 past scans doesn't need every finding's full text."""

    id: uuid.UUID
    asset_id: uuid.UUID | None = None
    target_url: str
    status: ScanStatus
    security_score: int | None
    started_at: datetime
    completed_at: datetime | None

    model_config = {"from_attributes": True}
