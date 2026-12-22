import json
import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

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
    check_id: str | None = None
    cwe: str | None = None

    model_config = {"from_attributes": True}


class Technology(BaseModel):
    name: str
    version: str = ""
    evidence: str = ""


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
    technologies: list[Technology] = []
    checks_run: list[str] = []

    model_config = {"from_attributes": True}

    @field_validator("technologies", mode="before")
    @classmethod
    def _parse_tech(cls, v):
        if isinstance(v, str):
            try:
                v = json.loads(v)
            except ValueError:
                return []
        return v or []

    @field_validator("checks_run", mode="before")
    @classmethod
    def _parse_checks(cls, v):
        if isinstance(v, str):
            return [x for x in v.split(",") if x]
        return v or []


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


class ScanDiffItem(BaseModel):
    check_id: str
    title: str
    severity: FindingSeverity


class ScanDiffResponse(BaseModel):
    scan_id: uuid.UUID
    previous_scan_id: uuid.UUID | None
    previous_score: int | None
    score: int | None
    new: list[ScanDiffItem]
    resolved: list[ScanDiffItem]
    unchanged: list[ScanDiffItem]
    not_compared: list[str] = Field(default=[], description="Check groups that ran in only one of the two scans.")
