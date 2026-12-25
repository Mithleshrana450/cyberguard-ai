"""
Pydantic schemas for authentication.

Why request and response schemas are SEPARATE classes, never the ORM model
directly:
  - UserCreate (request) requires a plaintext `password` field - that
    should NEVER appear in a response.
  - UserResponse (response) deliberately excludes `hashed_password` -
    even though it's just a hash, there's no reason to ever send it to
    the client. Being explicit about what leaves the server is a core
    security habit, not paranoia - it's how accidental data leaks happen
    in real APIs (a lazy `return db_user` that serializes the whole ORM
    object, hash included).
"""

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.models.user import UserRole


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=255)
    organization_name: str | None = Field(default=None, max_length=255)
    turnstile_token: str | None = None


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    turnstile_token: str | None = None


class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    role: UserRole
    is_active: bool
    is_verified: bool
    created_at: datetime

    # Lets Pydantic build this schema directly from a SQLAlchemy ORM object
    # (model.User) instead of requiring a manual dict conversion.
    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    # The refresh token is NOT in the body: it is set as an httpOnly cookie.
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    # Send back as the X-CSRF-Token header on /auth/refresh and /auth/logout.
    csrf_token: str


class TwoFactorNeeded(BaseModel):
    """The password was right, but there is no session yet: send the ticket with a code."""

    two_factor_required: bool = True
    ticket: str


_Code = Field(min_length=6, max_length=20)
_Password = Field(min_length=1, max_length=128)


class TwoFactorSignIn(BaseModel):
    ticket: str = Field(min_length=1, max_length=1000)
    code: str = _Code


class TwoFactorBegin(BaseModel):
    password: str = _Password


class TwoFactorConfirm(BaseModel):
    code: str = _Code


class TwoFactorChange(BaseModel):
    password: str = _Password
    code: str = _Code


class TwoFactorStatus(BaseModel):
    enabled: bool
    enabled_at: datetime | None
    backup_codes_left: int


class TwoFactorSetup(BaseModel):
    secret: str
    uri: str
    qr: list[str]  # rows of "0" and "1"


class BackupCodes(BaseModel):
    backup_codes: list[str]


class OrganizationName(BaseModel):
    id: uuid.UUID
    name: str

    model_config = {"from_attributes": True}


class AccountDeletionPreview(BaseModel):
    organizations_deleted: list[OrganizationName]
    organizations_left: list[OrganizationName]
    organizations_blocking: list[OrganizationName]
    forensic_cases_deleted: int
    last_platform_admin: bool
    two_factor: bool


class AccountDeletion(BaseModel):
    password: str = _Password
    code: str = Field(default="", max_length=20)
    # The organizations the person was told will be deleted. Anything else stops the deletion.
    organizations_deleted: list[uuid.UUID] = Field(max_length=100)


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    email: EmailStr
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    new_password: str = Field(min_length=8, max_length=128)


class MessageResponse(BaseModel):
    message: str
