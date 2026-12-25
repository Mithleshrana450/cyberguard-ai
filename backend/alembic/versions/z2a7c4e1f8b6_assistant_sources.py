"""AI assistant: sources, owner switch and daily limit

Revision ID: z2a7c4e1f8b6
Revises: y1f6b3d9e7a5

Two new columns and one small table; existing rows keep working (AI stays on, old answers have no sources).
Downgrading removes the stored sources, the switch and the counters.
"""

import sqlalchemy as sa
from alembic import op

revision = "z2a7c4e1f8b6"
down_revision = "y1f6b3d9e7a5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("ai_enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("chat_messages", sa.Column("parts", sa.Text(), nullable=True))
    op.create_table(
        "ai_usage",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("count", sa.Integer(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("ai_usage")
    op.drop_column("chat_messages", "parts")
    op.drop_column("organizations", "ai_enabled")
