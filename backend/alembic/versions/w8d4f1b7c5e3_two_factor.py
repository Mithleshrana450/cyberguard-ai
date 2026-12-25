"""Two-factor sign-in

Revision ID: w8d4f1b7c5e3
Revises: v7c3e9a6b4d2

New tables two_factor and two_factor_backup_codes. Nothing changes for existing accounts.

Downgrading deletes them: everyone signs in with only the password again.
"""

import sqlalchemy as sa
from alembic import op

revision = "w8d4f1b7c5e3"
down_revision = "v7c3e9a6b4d2"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "two_factor",
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("secret_encrypted", sa.String(255), nullable=False),
        sa.Column("enabled_at", TZ, nullable=True),
        sa.Column("last_step", sa.BigInteger(), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
    )
    op.create_table(
        "two_factor_backup_codes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False),
        sa.Column("used_at", TZ, nullable=True),
    )
    op.create_index("ix_two_factor_backup_codes_user_id", "two_factor_backup_codes", ["user_id"])


def downgrade() -> None:
    op.drop_table("two_factor_backup_codes")
    op.drop_table("two_factor")
