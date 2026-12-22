import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.organization import MemberStatus, OrgRole


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    industry: str | None = Field(default=None, max_length=64)


class OrganizationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    industry: str | None = Field(default=None, max_length=64)
    company_size: str | None = Field(default=None, max_length=32)
    country: str | None = Field(default=None, max_length=64)
    website: str | None = Field(default=None, max_length=255)
    onboarding_completed: bool | None = None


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
