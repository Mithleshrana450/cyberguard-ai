import uuid
from datetime import datetime

from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.organization import MemberStatus, OrgRole


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    industry: str | None = Field(default=None, max_length=64)


COMPANY_SIZES = ("1-10", "11-50", "51-200", "201-1000", "1001-5000", "5000+")


class OrganizationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    industry: str | None = Field(default=None, max_length=64)
    company_size: Literal["1-10", "11-50", "51-200", "201-1000", "1001-5000", "5000+"] | None = None
    country: str | None = Field(default=None, max_length=64)
    website: str | None = Field(default=None, max_length=255)
    onboarding_completed: bool | None = None
    two_person_actions: bool | None = None  # owner only
    ai_enabled: bool | None = None  # owner only
    notify_min_severity: Literal["low", "medium", "high", "critical"] | None = None

    @field_validator("name", "industry", "country", "website")
    @classmethod
    def _strip(cls, v):
        return v.strip() if isinstance(v, str) else v

    @field_validator("website")
    @classmethod
    def _website(cls, v):
        if not v:
            return v
        from urllib.parse import urlparse

        parsed = urlparse(v if "://" in v else f"https://{v}")
        if parsed.scheme not in ("http", "https") or not parsed.hostname or "." not in parsed.hostname:
            raise ValueError("website must be an http(s) address such as https://example.com")
        if parsed.username or parsed.password:
            raise ValueError("website must not contain credentials")
        return f"{parsed.scheme}://{parsed.hostname}{parsed.path.rstrip('/')}"


class OrganizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    industry: str | None
    company_size: str | None
    country: str | None
    website: str | None
    plan: str
    onboarding_completed: bool
    two_person_actions: bool
    ai_enabled: bool
    notify_min_severity: str
    created_at: datetime


class MembershipSummary(BaseModel):
    organization: OrganizationResponse
    role: OrgRole
    permissions: list[str]


class CurrentContextResponse(MembershipSummary):
    via_platform_admin: bool = False


class MemberResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str
    role: OrgRole
    status: MemberStatus
    department_id: uuid.UUID | None
    joined_at: datetime


class MemberUpdate(BaseModel):
    role: OrgRole | None = None
    status: MemberStatus | None = None
    department_id: uuid.UUID | None = None
    clear_department: bool = False


class DepartmentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)


class DepartmentUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)


class DepartmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str
    created_at: datetime


class InvitationCreate(BaseModel):
    email: EmailStr
    role: OrgRole = OrgRole.VIEWER


class InvitationResponse(BaseModel):
    id: uuid.UUID
    email: str
    role: OrgRole
    status: str
    expires_at: datetime
    created_at: datetime


class InvitationCreatedResponse(InvitationResponse):
    # Returned ONCE to the inviter so the link can be shared manually if email
    # delivery is not configured. Never stored in plaintext.
    invite_url: str
    email_sent: bool


class InvitationAccept(BaseModel):
    token: str = Field(min_length=16, max_length=128)


class OrgAuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_id: uuid.UUID | None
    action: str
    target_user_id: uuid.UUID | None
    details: str
    created_at: datetime


# ----------------------------------------------------------- Phase 3.3b ---

class OnboardingSteps(BaseModel):
    profile: bool
    department: bool
    asset: bool
    verified_asset: bool
    scan: bool
    team_invited: bool


class OnboardingStatusResponse(BaseModel):
    completed: bool
    steps: OnboardingSteps
    done: int
    total: int
    can_manage: bool


class PlanRef(BaseModel):
    code: str
    name: str


class UsageLimits(BaseModel):
    scans_per_month: int | None
    assets: int | None
    seats: int | None
    teams: int | None
    schedules: int | None = None
    siem_events_per_day: int | None = None
    siem_retention_days: int | None = None
    ingest_keys: int | None = None
    iocs: int | None = None
    devices: int | None = None
    monitors: int | None = None
    network_retention_days: int | None = None
    telemetry_sources: int | None = None
    open_cases: int | None = None


class UsageCounts(BaseModel):
    scans_this_month: int
    assets: int
    seats: int
    active_members: int
    pending_invitations: int
    teams: int
    schedules: int = 0
    siem_events_today: int = 0
    ingest_keys: int = 0
    iocs: int = 0
    devices: int = 0
    telemetry_sources: int = 0
    open_cases: int = 0
    monitors: int = 0


class UsageResponse(BaseModel):
    plan: PlanRef
    limits: UsageLimits
    usage: UsageCounts
    period_start: datetime


class TeamCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    department_id: uuid.UUID | None = None


class TeamUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    department_id: uuid.UUID | None = None
    clear_department: bool = False


class TeamResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    department_id: uuid.UUID | None
    member_ids: list[uuid.UUID]
    created_at: datetime


class TeamMemberAdd(BaseModel):
    member_id: uuid.UUID


class PlanAssign(BaseModel):
    plan: Literal["free", "pro", "enterprise"]


class AdminOrganizationResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    plan: str
    members: int
    created_at: datetime
