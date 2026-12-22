"""
Asset Intelligence models (Phase 3.4).

An Asset is something an organization owns and wants to track. Only assets
whose ownership has been VERIFIED (DNS TXT or HTTP well-known file) may be
targeted by active scans - see services/asset_service.authorize_scan_target.
"""

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, Enum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _enum(cls, length=32):
    # VARCHAR + CHECK rather than a native PG enum: adding a value later is a
    # plain migration instead of ALTER TYPE.
    return Enum(cls, native_enum=False, length=length, values_callable=lambda e: [x.value for x in e])


class AssetType(str, enum.Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    WEB_APPLICATION = "web_application"
    API = "api"
    IP_ADDRESS = "ip_address"
    IP_RANGE = "ip_range"
    SERVER = "server"
    ENDPOINT = "endpoint"
    NETWORK_DEVICE = "network_device"
    DATABASE = "database"
    CLOUD_ACCOUNT = "cloud_account"
    MOBILE_APP = "mobile_app"
    OTHER = "other"


# Types whose identifier is a hostname, and which can therefore be verified
# and scanned over HTTP(S).
HOST_TYPES = frozenset({AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.WEB_APPLICATION, AssetType.API})
VERIFIABLE_TYPES = HOST_TYPES | {AssetType.IP_ADDRESS}


class AssetEnvironment(str, enum.Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TEST = "test"


class AssetStatus(str, enum.Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    DECOMMISSIONED = "decommissioned"


class VerificationStatus(str, enum.Enum):
    UNVERIFIED = "unverified"
    PENDING = "pending"
    VERIFIED = "verified"


class VerificationMethod(str, enum.Enum):
    DNS_TXT = "dns_txt"
    HTTP_FILE = "http_file"


class ChallengeStatus(str, enum.Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "asset_type", "identifier", name="uq_asset_org_type_identifier"),
        CheckConstraint("criticality BETWEEN 1 AND 5", name="ck_assets_criticality_range"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(_enum(AssetType), nullable=False)
    # Normalized: hostname (host types), canonical IP / CIDR, or trimmed text.
    identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    # Hostname or IP used for verification and scan-target matching (null for
    # types that cannot be scanned over HTTP).
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    environment: Mapped[AssetEnvironment] = mapped_column(
        _enum(AssetEnvironment), nullable=False, default=AssetEnvironment.PRODUCTION
    )
    criticality: Mapped[int] = mapped_column(Integer, nullable=False, default=3)  # 1 (low) - 5 (critical)
    status: Mapped[AssetStatus] = mapped_column(_enum(AssetStatus), nullable=False, default=AssetStatus.ACTIVE)
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="")  # comma-separated, normalized
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    department_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("departments.id", ondelete="SET NULL"), nullable=True
    )
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    verification_status: Mapped[VerificationStatus] = mapped_column(
        _enum(VerificationStatus), nullable=False, default=VerificationStatus.UNVERIFIED
    )
    verification_method: Mapped[VerificationMethod | None] = mapped_column(_enum(VerificationMethod), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Null until the asset has a completed scan - never an invented number.
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class AssetVerification(Base):
    """One ownership-verification challenge. The token is a public challenge
    (it must be published in DNS or on the site), so it is stored as-is; its
    security comes from being unguessable and bound to this org + asset."""

    __tablename__ = "asset_verifications"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    method: Mapped[VerificationMethod] = mapped_column(_enum(VerificationMethod), nullable=False)
    token: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[ChallengeStatus] = mapped_column(
        _enum(ChallengeStatus), nullable=False, default=ChallengeStatus.PENDING
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AssetHistory(Base):
    __tablename__ = "asset_history"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
