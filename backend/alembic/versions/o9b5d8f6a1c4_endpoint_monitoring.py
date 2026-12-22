"""Endpoint monitoring: enrolment tokens, devices, software inventory (Phase 4.5)

Revision ID: o9b5d8f6a1c4
Revises: n8a4c7e5f0b3

Also links SIEM events to the device that sent them (`siem_events.device_id`,
nullable; existing events are unchanged).
"""

import sqlalchemy as sa
from alembic import op

revision = "o9b5d8f6a1c4"
down_revision = "n8a4c7e5f0b3"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "endpoint_enrollment_tokens",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False, unique=True),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("max_uses", sa.Integer(), nullable=True),
        sa.Column("uses", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("expires_at", TZ, nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", TZ, nullable=True),
        sa.Column("last_used_at", TZ, nullable=True),
        sa.Column("revoked_at", TZ, nullable=True),
    )
    op.create_index("ix_endpoint_enrollment_tokens_organization_id", "endpoint_enrollment_tokens", ["organization_id"])

    op.create_table(
        "endpoint_devices",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False, server_default=""),
        sa.Column("platform", sa.String(20), nullable=False, server_default="other"),
        sa.Column("os_name", sa.String(120), nullable=False, server_default=""),
        sa.Column("os_version", sa.String(120), nullable=False, server_default=""),
        sa.Column("arch", sa.String(30), nullable=False, server_default=""),
        sa.Column("agent_version", sa.String(30), nullable=False, server_default=""),
        sa.Column("machine_key", sa.String(64), nullable=False),
        sa.Column("credential_prefix", sa.String(16), nullable=False, unique=True),
        sa.Column("credential_hash", sa.String(64), nullable=False),
        sa.Column("enrollment_token_id", sa.Uuid(),
                  sa.ForeignKey("endpoint_enrollment_tokens.id", ondelete="SET NULL"), nullable=True),
        sa.Column("enrolled_at", TZ, nullable=True),
        sa.Column("last_seen_at", TZ, nullable=True),
        sa.Column("last_ip", sa.String(64), nullable=True),
        sa.Column("heartbeat_interval", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("ip_addresses", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("cpu_count", sa.Integer(), nullable=True),
        sa.Column("cpu_percent", sa.Float(), nullable=True),
        sa.Column("memory_total_mb", sa.Integer(), nullable=True),
        sa.Column("memory_percent", sa.Float(), nullable=True),
        sa.Column("disks", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("uptime_seconds", sa.BigInteger(), nullable=True),
        sa.Column("log_sources", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("software_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("inventory_at", TZ, nullable=True),
        sa.Column("events_received", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_event_at", TZ, nullable=True),
        sa.Column("offline_alerted_at", TZ, nullable=True),
        sa.Column("revoked_at", TZ, nullable=True),
        sa.Column("revoked_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
    )
    op.create_index("ix_endpoint_devices_organization_id", "endpoint_devices", ["organization_id"])
    op.create_index("ix_endpoint_devices_machine_key", "endpoint_devices", ["machine_key"])
    op.create_index("ix_endpoint_devices_last_seen_at", "endpoint_devices", ["last_seen_at"])

    op.create_table(
        "endpoint_software",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("endpoint_devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("version", sa.String(120), nullable=False, server_default=""),
        sa.Column("publisher", sa.String(255), nullable=False, server_default=""),
        sa.UniqueConstraint("device_id", "name", "version", name="uq_endpoint_software"),
    )
    op.create_index("ix_endpoint_software_organization_id", "endpoint_software", ["organization_id"])
    op.create_index("ix_endpoint_software_device_id", "endpoint_software", ["device_id"])

    with op.batch_alter_table("siem_events") as batch:
        batch.add_column(sa.Column("device_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key("fk_siem_events_device_id", "endpoint_devices", ["device_id"], ["id"],
                                 ondelete="SET NULL")
        batch.create_index("ix_siem_events_device_id", ["device_id"])


def downgrade() -> None:
    with op.batch_alter_table("siem_events") as batch:
        batch.drop_index("ix_siem_events_device_id")
        batch.drop_constraint("fk_siem_events_device_id", type_="foreignkey")
        batch.drop_column("device_id")
    op.drop_table("endpoint_software")
    op.drop_table("endpoint_devices")
    op.drop_table("endpoint_enrollment_tokens")
