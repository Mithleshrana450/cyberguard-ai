"""Response actions with approval (Phase 4.9b)

Revision ID: u6b2d8f5a3c1
Revises: t5a1c7e4f9b2

* new table incident_actions
* organizations.two_person_actions, on for every organization

Downgrading deletes the record of all response actions. Changes they made (revoked devices and keys, suspended
members, added indicators) stay.
"""

import sqlalchemy as sa
from alembic import op

revision = "u6b2d8f5a3c1"
down_revision = "t5a1c7e4f9b2"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def _user(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.Uuid(), sa.ForeignKey("users.id"), nullable=nullable)


def upgrade() -> None:
    op.add_column("organizations", sa.Column("two_person_actions", sa.Boolean(), nullable=False,
                                             server_default=sa.true()))
    op.create_table(
        "incident_actions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=True),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        _user("requested_by", nullable=False),
        sa.Column("requested_at", TZ, nullable=False),
        _user("decided_by"),
        sa.Column("decided_at", TZ, nullable=True),
        _user("finished_by"),
        sa.Column("finished_at", TZ, nullable=True),
        sa.Column("result", sa.Text(), nullable=False),
        sa.CheckConstraint("status IN ('pending', 'approved', 'done', 'rejected', 'cancelled')",
                           name="ck_incident_actions_status"),
    )
    op.create_index("ix_incident_actions_incident_id", "incident_actions", ["incident_id"])


def downgrade() -> None:
    op.drop_table("incident_actions")
    with op.batch_alter_table("organizations") as batch:
        batch.drop_column("two_person_actions")
