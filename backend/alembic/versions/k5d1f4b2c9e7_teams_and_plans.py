"""Phase 3.3b: teams, team_members; plan codes normalized

Revision ID: k5d1f4b2c9e7
Revises: j4c9e3a1b7d8
Create Date: 2026-12-22 14:00:00.000000

Plans and usage limits need no new tables: limits are a code catalog
(app/core/plans.py) keyed by the existing `organizations.plan` column and
usage is counted from real rows. This migration only normalizes any
unexpected plan values to 'free' so no organization is silently unlimited.
"""
import sqlalchemy as sa
from alembic import op

revision = "k5d1f4b2c9e7"
down_revision = "j4c9e3a1b7d8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "teams",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("department_id", sa.Uuid(), sa.ForeignKey("departments.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "name", name="uq_team_org_name"),
    )
    op.create_index("ix_teams_organization_id", "teams", ["organization_id"])

    op.create_table(
        "team_members",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("team_id", sa.Uuid(), sa.ForeignKey("teams.id", ondelete="CASCADE"), nullable=False),
        sa.Column("member_id", sa.Uuid(), sa.ForeignKey("organization_members.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("team_id", "member_id", name="uq_team_member"),
    )
    op.create_index("ix_team_members_team_id", "team_members", ["team_id"])
    op.create_index("ix_team_members_member_id", "team_members", ["member_id"])

    op.execute("UPDATE organizations SET plan = 'free' WHERE plan IS NULL OR plan NOT IN ('free', 'pro', 'enterprise')")


def downgrade() -> None:
    op.drop_index("ix_team_members_member_id", table_name="team_members")
    op.drop_index("ix_team_members_team_id", table_name="team_members")
    op.drop_table("team_members")
    op.drop_index("ix_teams_organization_id", table_name="teams")
    op.drop_table("teams")
