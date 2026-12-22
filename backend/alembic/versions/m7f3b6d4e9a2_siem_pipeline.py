"""SIEM log pipeline: ingest keys, normalized events, detections, rule settings (Phase 4.3)

Revision ID: m7f3b6d4e9a2
Revises: l6e2a5c3d8f1
"""

import sqlalchemy as sa
from alembic import op

revision = "m7f3b6d4e9a2"
down_revision = "l6e2a5c3d8f1"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "siem_ingest_keys",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False, unique=True),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", TZ, nullable=True),
        sa.Column("last_used_at", TZ, nullable=True),
        sa.Column("revoked_at", TZ, nullable=True),
    )
    op.create_index("ix_siem_ingest_keys_organization_id", "siem_ingest_keys", ["organization_id"])

    op.create_table(
        "siem_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ingest_key_id", sa.Uuid(), sa.ForeignKey("siem_ingest_keys.id", ondelete="SET NULL"), nullable=True),
        sa.Column("received_at", TZ, nullable=True),
        sa.Column("event_time", TZ, nullable=False),
        sa.Column("source", sa.String(120), nullable=False, server_default=""),
        sa.Column("source_type", sa.String(30), nullable=False),
        sa.Column("category", sa.String(30), nullable=False, server_default="other"),
        sa.Column("action", sa.String(80), nullable=False, server_default=""),
        sa.Column("outcome", sa.String(10), nullable=False, server_default="unknown"),
        sa.Column("severity", sa.String(10), nullable=False, server_default="info"),
        sa.Column("user_name", sa.String(255), nullable=True),
        sa.Column("src_ip", sa.String(64), nullable=True),
        sa.Column("dst_ip", sa.String(64), nullable=True),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("file_hash", sa.String(128), nullable=True),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("raw", sa.Text(), nullable=False, server_default=""),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_siem_events_organization_id", "siem_events", ["organization_id"])
    op.create_index("ix_siem_events_received_at", "siem_events", ["received_at"])
    op.create_index("ix_siem_events_org_time", "siem_events", ["organization_id", "event_time"])

    op.create_table(
        "siem_alerts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_id", sa.String(60), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="new"),
        sa.Column("dedup_key", sa.String(64), nullable=False),
        sa.Column("group_label", sa.String(500), nullable=False, server_default=""),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("src_ip", sa.String(64), nullable=True),
        sa.Column("user_name", sa.String(255), nullable=True),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("sample_event_ids", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("first_seen_at", TZ, nullable=True),
        sa.Column("last_seen_at", TZ, nullable=True),
        sa.Column("status_note", sa.Text(), nullable=False, server_default=""),
        sa.Column("status_changed_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("resolved_at", TZ, nullable=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", TZ, nullable=True),
        sa.Column("updated_at", TZ, nullable=True),
    )
    op.create_index("ix_siem_alerts_organization_id", "siem_alerts", ["organization_id"])
    op.create_index("ix_siem_alerts_rule_id", "siem_alerts", ["rule_id"])
    op.create_index("ix_siem_alerts_status", "siem_alerts", ["status"])
    op.create_index("ix_siem_alerts_org_dedup", "siem_alerts", ["organization_id", "dedup_key"])

    op.create_table(
        "siem_rule_settings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_id", sa.String(60), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("updated_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("updated_at", TZ, nullable=True),
        sa.UniqueConstraint("organization_id", "rule_id", name="uq_siem_rule_org"),
    )
    op.create_index("ix_siem_rule_settings_organization_id", "siem_rule_settings", ["organization_id"])


def downgrade() -> None:
    op.drop_table("siem_rule_settings")
    op.drop_table("siem_alerts")
    op.drop_table("siem_events")
    op.drop_table("siem_ingest_keys")
