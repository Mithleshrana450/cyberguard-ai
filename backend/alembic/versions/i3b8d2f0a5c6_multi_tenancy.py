"""Phase 3.1 multi-tenancy: organizations, members, departments, invitations, organization_id everywhere

Backfill strategy (never widens access):
  * every existing user gets a personal organization and is its OWNER;
  * every tenant-owned row is assigned to its creator's organization
    (scans/lookups/forensics/phishing/network/chat by user_id, incidents by
    created_by), so data that was private per user stays private;
  * security_alerts and audit_logs keep organization_id NULL = platform-level
    records (visible to platform administrators only).

Then organization_id becomes NOT NULL on the per-user tables.

Revision ID: i3b8d2f0a5c6
Revises: h2a7c1e9d4b3
Create Date: 2026-12-21 18:00:00.000000
"""
import re
import uuid
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "i3b8d2f0a5c6"
down_revision = "h2a7c1e9d4b3"
branch_labels = None
depends_on = None

ROLE_VALUES = (
    "owner", "admin", "soc_manager", "security_analyst", "incident_responder",
    "vulnerability_manager", "auditor", "viewer",
)

# table -> column identifying the owning user
OWNED_TABLES = {
    "scans": "user_id",
    "threat_lookups": "user_id",
    "forensics_records": "user_id",
    "phishing_analyses": "user_id",
    "network_scans": "user_id",
    "chat_messages": "user_id",
    "incidents": "created_by",
}
PLATFORM_NULLABLE_TABLES = ("security_alerts", "audit_logs")


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "org").lower()).strip("-")
    return (slug or "org")[:60]


def upgrade() -> None:
    role_enum = sa.Enum(*ROLE_VALUES, name="orgrole", native_enum=False, length=32)
    status_enum = sa.Enum("active", "suspended", name="memberstatus", native_enum=False, length=16)

    op.create_table(
        "organizations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("slug", sa.String(80), nullable=False),
        sa.Column("industry", sa.String(64), nullable=True),
        sa.Column("company_size", sa.String(32), nullable=True),
        sa.Column("country", sa.String(64), nullable=True),
        sa.Column("website", sa.String(255), nullable=True),
        sa.Column("plan", sa.String(32), nullable=False, server_default="free"),
        sa.Column("onboarding_completed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    op.create_table(
        "departments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "name", name="uq_department_org_name"),
    )
    op.create_index("ix_departments_organization_id", "departments", ["organization_id"])

    op.create_table(
        "organization_members",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role", role_enum, nullable=False),
        sa.Column("status", status_enum, nullable=False),
        sa.Column("department_id", sa.Uuid(), sa.ForeignKey("departments.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_member_org_user"),
    )
    op.create_index("ix_organization_members_organization_id", "organization_members", ["organization_id"])
    op.create_index("ix_organization_members_user_id", "organization_members", ["user_id"])

    op.create_table(
        "invitations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("role", role_enum, nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("invited_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_invitations_organization_id", "invitations", ["organization_id"])
    op.create_index("ix_invitations_email", "invitations", ["email"])

    # 1) nullable organization_id everywhere
    for table in (*OWNED_TABLES, *PLATFORM_NULLABLE_TABLES):
        op.add_column(table, sa.Column("organization_id", sa.Uuid(), nullable=True))

    # 2) backfill: personal organization per existing user
    bind = op.get_bind()
    users = bind.execute(sa.text("SELECT id, full_name, email FROM users")).fetchall()
    now = datetime.now(timezone.utc)
    orgs_t = sa.table(
        "organizations",
        sa.column("id", sa.Uuid()), sa.column("name", sa.String()), sa.column("slug", sa.String()),
        sa.column("plan", sa.String()), sa.column("onboarding_completed", sa.Boolean()),
        sa.column("created_by", sa.Uuid()), sa.column("created_at", sa.DateTime(timezone=True)),
    )
    members_t = sa.table(
        "organization_members",
        sa.column("id", sa.Uuid()), sa.column("organization_id", sa.Uuid()), sa.column("user_id", sa.Uuid()),
        sa.column("role", sa.String()), sa.column("status", sa.String()),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    for user_id, full_name, email in users:
        uid = user_id if isinstance(user_id, uuid.UUID) else uuid.UUID(str(user_id))
        org_id = uuid.uuid4()
        display = (full_name or email.split("@")[0]).strip()
        bind.execute(
            orgs_t.insert().values(
                id=org_id, name=f"{display}'s Organization"[:255],
                slug=f"{_slugify(display)}-{org_id.hex[:6]}", plan="free",
                onboarding_completed=False, created_by=uid, created_at=now,
            )
        )
        bind.execute(
            members_t.insert().values(
                id=uuid.uuid4(), organization_id=org_id, user_id=uid, role="owner", status="active", created_at=now,
            )
        )

    # assign every owned row to its creator's (single, personal) organization
    for table, owner_col in OWNED_TABLES.items():
        op.execute(
            f"UPDATE {table} SET organization_id = ("
            f"SELECT m.organization_id FROM organization_members m WHERE m.user_id = {table}.{owner_col}"
            f") WHERE organization_id IS NULL"
        )

    # 3) enforce NOT NULL + FK + composite index
    for table in OWNED_TABLES:
        with op.batch_alter_table(table) as batch:
            batch.alter_column("organization_id", existing_type=sa.Uuid(), nullable=False)
            batch.create_foreign_key(f"fk_{table}_organization_id", "organizations", ["organization_id"], ["id"])
        op.create_index(f"ix_{table}_organization_id", table, ["organization_id"])
    for table in PLATFORM_NULLABLE_TABLES:
        with op.batch_alter_table(table) as batch:
            batch.create_foreign_key(f"fk_{table}_organization_id", "organizations", ["organization_id"], ["id"])
        op.create_index(f"ix_{table}_organization_id", table, ["organization_id"])


def downgrade() -> None:
    for table in (*OWNED_TABLES, *PLATFORM_NULLABLE_TABLES):
        op.drop_index(f"ix_{table}_organization_id", table_name=table)
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(f"fk_{table}_organization_id", type_="foreignkey")
            batch.drop_column("organization_id")
    op.drop_table("invitations")
    op.drop_table("organization_members")
    op.drop_table("departments")
    op.drop_table("organizations")
