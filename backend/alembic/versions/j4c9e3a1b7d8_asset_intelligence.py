"""Phase 3.4 Asset Intelligence: assets, asset_verifications, asset_history, scans.asset_id

Revision ID: j4c9e3a1b7d8
Revises: i3b8d2f0a5c6
Create Date: 2026-12-22 10:00:00.000000
"""
import sqlalchemy as sa
from alembic import op

revision = "j4c9e3a1b7d8"
down_revision = "i3b8d2f0a5c6"
branch_labels = None
depends_on = None


def _enum(name, *values, length=32):
    return sa.Enum(*values, name=name, native_enum=False, length=length)


ASSET_TYPES = (
    "domain", "subdomain", "web_application", "api", "ip_address", "ip_range", "server", "endpoint",
    "network_device", "database", "cloud_account", "mobile_app", "other",
)


def upgrade() -> None:
    op.create_table(
        "assets",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("asset_type", _enum("assettype", *ASSET_TYPES), nullable=False),
        sa.Column("identifier", sa.String(255), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("environment", _enum("assetenvironment", "production", "staging", "development", "test"),
                  nullable=False),
        sa.Column("criticality", sa.Integer(), nullable=False),
        sa.Column("status", _enum("assetstatus", "active", "inactive", "decommissioned"), nullable=False),
        sa.Column("tags", sa.Text(), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("department_id", sa.Uuid(), sa.ForeignKey("departments.id", ondelete="SET NULL"), nullable=True),
        sa.Column("owner_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("verification_status", _enum("verificationstatus", "unverified", "pending", "verified"),
                  nullable=False),
        sa.Column("verification_method", _enum("verificationmethod", "dns_txt", "http_file"), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("last_scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("criticality BETWEEN 1 AND 5", name="ck_assets_criticality_range"),
        sa.UniqueConstraint("organization_id", "asset_type", "identifier", name="uq_asset_org_type_identifier"),
    )
    op.create_index("ix_assets_organization_id", "assets", ["organization_id"])
    op.create_index("ix_assets_hostname", "assets", ["hostname"])

    op.create_table(
        "asset_verifications",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("method", _enum("verificationmethod", "dns_txt", "http_file"), nullable=False),
        sa.Column("token", sa.String(128), nullable=False),
        sa.Column("status", _enum("challengestatus", "pending", "verified", "failed", "expired", "superseded"),
                  nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_asset_verifications_organization_id", "asset_verifications", ["organization_id"])
    op.create_index("ix_asset_verifications_asset_id", "asset_verifications", ["asset_id"])

    op.create_table(
        "asset_history",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("event", sa.String(64), nullable=False),
        sa.Column("details", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_asset_history_organization_id", "asset_history", ["organization_id"])
    op.create_index("ix_asset_history_asset_id", "asset_history", ["asset_id"])
    op.create_index("ix_asset_history_created_at", "asset_history", ["created_at"])

    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("asset_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key("fk_scans_asset_id", "assets", ["asset_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_scans_asset_id", "scans", ["asset_id"])


def downgrade() -> None:
    op.drop_index("ix_scans_asset_id", table_name="scans")
    with op.batch_alter_table("scans") as batch:
        batch.drop_constraint("fk_scans_asset_id", type_="foreignkey")
        batch.drop_column("asset_id")
    op.drop_table("asset_history")
    op.drop_table("asset_verifications")
    op.drop_table("assets")
