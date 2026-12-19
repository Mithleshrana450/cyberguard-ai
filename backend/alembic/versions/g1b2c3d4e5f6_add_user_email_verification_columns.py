"""Add email verification columns to users table

Revision ID: g1b2c3d4e5f6
Revises: d4e6a17c3f50
Create Date: 2026-12-19 11:50:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "g1b2c3d4e5f6"
down_revision = "d4e6a17c3f50"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = {col["name"] for col in inspector.get_columns("users")}

    if "is_verified" not in existing:
        op.add_column(
            "users",
            sa.Column("is_verified", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        )
    if "verification_code" not in existing:
        op.add_column("users", sa.Column("verification_code", sa.String(length=64), nullable=True))
    if "verification_expires_at" not in existing:
        op.add_column(
            "users",
            sa.Column("verification_expires_at", sa.DateTime(timezone=True), nullable=True),
        )


def downgrade() -> None:
    op.drop_column("users", "verification_expires_at")
    op.drop_column("users", "verification_code")
    op.drop_column("users", "is_verified")
