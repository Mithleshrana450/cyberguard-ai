"""Firewall syslog and NetFlow/IPFIX through collectors (Phase 4.6b)

Revision ID: q2d7f1b8c3e6
Revises: p1c6e9a7b2d5

* endpoint_devices.collector_syslog_port (default 5514) and collector_flow_port (default 2055)
* siem_events.dst_port and siem_events.protocol (nullable; firewall and flow events)
* new tables network_telemetry_sources, network_flow_buckets, network_flow_records

Existing rows are unchanged.
"""

import sqlalchemy as sa
from alembic import op

revision = "q2d7f1b8c3e6"
down_revision = "p1c6e9a7b2d5"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
BIGID = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    with op.batch_alter_table("endpoint_devices") as batch:
        batch.add_column(sa.Column("collector_syslog_port", sa.Integer(), nullable=False, server_default=sa.text("5514")))
        batch.add_column(sa.Column("collector_flow_port", sa.Integer(), nullable=False, server_default=sa.text("2055")))

    with op.batch_alter_table("siem_events") as batch:
        batch.add_column(sa.Column("dst_port", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("protocol", sa.String(10), nullable=True))

    op.create_table(
        "network_telemetry_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("collector_id", sa.Uuid(), sa.ForeignKey("endpoint_devices.id", ondelete="SET NULL"), nullable=True),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("address", sa.String(64), nullable=False),
        sa.Column("syslog_format", sa.String(20), nullable=False, server_default="auto"),
        sa.Column("outbound_alert_mb", sa.Integer(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_received_at", TZ, nullable=True),
        sa.Column("received_total", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("dropped_total", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("sampling_interval", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(300), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", TZ, nullable=True),
    )
    op.create_index("ix_network_telemetry_sources_organization_id", "network_telemetry_sources", ["organization_id"])
    op.create_index("ix_network_telemetry_sources_collector_id", "network_telemetry_sources", ["collector_id"])

    op.create_table(
        "network_flow_buckets",
        sa.Column("id", BIGID, primary_key=True, autoincrement=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("network_telemetry_sources.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("bucket_start", TZ, nullable=False),
        sa.Column("bytes_in", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("bytes_out", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("bytes_internal", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("bytes_external", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("packets", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("flows", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("conversations", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sampling_interval", sa.Integer(), nullable=True),
        sa.UniqueConstraint("source_id", "bucket_start", name="uq_network_flow_buckets_source_start"),
    )
    op.create_index("ix_network_flow_buckets_org_start", "network_flow_buckets", ["organization_id", "bucket_start"])

    op.create_table(
        "network_flow_records",
        sa.Column("id", BIGID, primary_key=True, autoincrement=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("network_telemetry_sources.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("bucket_start", TZ, nullable=False),
        sa.Column("src_ip", sa.String(64), nullable=False),
        sa.Column("dst_ip", sa.String(64), nullable=False),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("direction", sa.String(10), nullable=False),
        sa.Column("bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("packets", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("flows", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_network_flow_records_source_start", "network_flow_records", ["source_id", "bucket_start"])
    op.create_index("ix_network_flow_records_org_start", "network_flow_records", ["organization_id", "bucket_start"])


def downgrade() -> None:
    op.drop_index("ix_network_flow_records_org_start", table_name="network_flow_records")
    op.drop_index("ix_network_flow_records_source_start", table_name="network_flow_records")
    op.drop_table("network_flow_records")
    op.drop_index("ix_network_flow_buckets_org_start", table_name="network_flow_buckets")
    op.drop_table("network_flow_buckets")
    op.drop_index("ix_network_telemetry_sources_collector_id", table_name="network_telemetry_sources")
    op.drop_index("ix_network_telemetry_sources_organization_id", table_name="network_telemetry_sources")
    op.drop_table("network_telemetry_sources")
    with op.batch_alter_table("siem_events") as batch:
        batch.drop_column("protocol")
        batch.drop_column("dst_port")
    with op.batch_alter_table("endpoint_devices") as batch:
        batch.drop_column("collector_flow_port")
        batch.drop_column("collector_syslog_port")
