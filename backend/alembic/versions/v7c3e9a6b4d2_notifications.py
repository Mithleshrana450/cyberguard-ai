"""Notifications in the app and by email (Phase 5.1)

Revision ID: v7c3e9a6b4d2
Revises: u6b2d8f5a3c1

* new tables notifications and notification_settings
* organizations.notify_min_severity, "high" for every organization
* incidents.overdue_notified_for: the due date people were already told about

Downgrading deletes all notifications and email choices.
"""

import sqlalchemy as sa
from alembic import op

revision = "v7c3e9a6b4d2"
down_revision = "u6b2d8f5a3c1"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def _owner_columns() -> list[sa.Column]:
    return [
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    ]


def upgrade() -> None:
    op.add_column("organizations", sa.Column("notify_min_severity", sa.String(10), nullable=False,
                                             server_default="high"))
    op.add_column("incidents", sa.Column("overdue_notified_for", TZ, nullable=True))
    op.create_table(
        "notifications",
        *_owner_columns(),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(10), nullable=True),
        sa.Column("title", sa.String(400), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=True),
        sa.Column("group_key", sa.String(120), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("updated_at", TZ, nullable=False),
        sa.Column("read_at", TZ, nullable=True),
        sa.Column("email_text", sa.String(200), nullable=False),
        sa.Column("email_status", sa.String(10), nullable=False),
        sa.Column("email_attempts", sa.Integer(), nullable=False),
        sa.Column("email_next_at", TZ, nullable=True),
        sa.Column("emailed_at", TZ, nullable=True),
        sa.CheckConstraint("email_status IN ('none', 'pending', 'sent', 'failed', 'skipped')",
                           name="ck_notifications_email_status"),
    )
    op.create_index("ix_notifications_reader", "notifications", ["organization_id", "user_id", "updated_at"])
    op.create_index("ix_notifications_email", "notifications", ["email_status", "email_next_at"])
    op.create_table(
        "notification_settings",
        *_owner_columns(),
        sa.Column("email_off", sa.Text(), nullable=False),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_notification_settings_person"),
    )


def downgrade() -> None:
    op.drop_table("notification_settings")
    op.drop_table("notifications")
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("overdue_notified_for")
    with op.batch_alter_table("organizations") as batch:
        batch.drop_column("notify_min_severity")
