"""Network monitoring through collectors: monitors, results, SNMP interfaces (Phase 4.6)

Revision ID: p1c6e9a7b2d5
Revises: o9b5d8f6a1c4

* endpoint_devices.collector_enabled (default false)
* network_scans: collector_id, started_at, completed_at; status values
  'pending' and 'running' for discovery jobs run by a collector
* new tables network_monitors, network_monitor_results, network_interfaces,
  network_interface_samples

Existing scans, hosts and devices are unchanged.
"""

import sqlalchemy as sa
from alembic import op

revision = "p1c6e9a7b2d5"
down_revision = "o9b5d8f6a1c4"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
BIGID = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # PostgreSQL 12+ allows ADD VALUE in a transaction when the value is not used in it (it is not).
        op.execute("ALTER TYPE networkscanstatus ADD VALUE IF NOT EXISTS 'pending'")
        op.execute("ALTER TYPE networkscanstatus ADD VALUE IF NOT EXISTS 'running'")

    with op.batch_alter_table("endpoint_devices") as batch:
        batch.add_column(sa.Column("collector_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))

    with op.batch_alter_table("network_scans") as batch:
        batch.add_column(sa.Column("collector_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("started_at", TZ, nullable=True))
        batch.add_column(sa.Column("completed_at", TZ, nullable=True))
        batch.create_foreign_key("fk_network_scans_collector_id", "endpoint_devices", ["collector_id"], ["id"],
                                 ondelete="SET NULL")
        batch.create_index("ix_network_scans_collector_id", ["collector_id"])

    op.create_table(
        "network_monitors",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("collector_id", sa.Uuid(), sa.ForeignKey("endpoint_devices.id", ondelete="SET NULL"), nullable=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("check_type", sa.String(10), nullable=False),
        sa.Column("target", sa.String(253), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("snmp_profile", sa.String(40), nullable=True),
        sa.Column("interval_seconds", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("timeout_ms", sa.Integer(), nullable=False, server_default="2000"),
        sa.Column("failure_threshold", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("latency_warn_ms", sa.Integer(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(10), nullable=False, server_default="pending"),
        sa.Column("last_check_at", TZ, nullable=True),
        sa.Column("last_change_at", TZ, nullable=True),
        sa.Column("last_latency_ms", sa.Float(), nullable=True),
        sa.Column("last_loss_pct", sa.Float(), nullable=True),
        sa.Column("last_error", sa.String(300), nullable=True),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("down_alerted_at", TZ, nullable=True),
        sa.Column("sys_name", sa.String(255), nullable=True),
        sa.Column("sys_descr", sa.String(500), nullable=True),
        sa.Column("sys_uptime_seconds", sa.BigInteger(), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", TZ, nullable=True),
    )
    op.create_index("ix_network_monitors_organization_id", "network_monitors", ["organization_id"])
    op.create_index("ix_network_monitors_collector_id", "network_monitors", ["collector_id"])

    op.create_table(
        "network_monitor_results",
        sa.Column("id", BIGID, primary_key=True, autoincrement=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("monitor_id", sa.Uuid(), sa.ForeignKey("network_monitors.id", ondelete="CASCADE"), nullable=False),
        sa.Column("checked_at", TZ, nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=True),
        sa.Column("loss_pct", sa.Float(), nullable=True),
        sa.Column("error", sa.String(300), nullable=True),
    )
    op.create_index("ix_network_monitor_results_organization_id", "network_monitor_results", ["organization_id"])
    op.create_index("ix_network_monitor_results_checked_at", "network_monitor_results", ["checked_at"])
    op.create_index("ix_network_monitor_results_monitor_time", "network_monitor_results", ["monitor_id", "checked_at"])

    op.create_table(
        "network_interfaces",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("monitor_id", sa.Uuid(), sa.ForeignKey("network_monitors.id", ondelete="CASCADE"), nullable=False),
        sa.Column("if_index", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(255), nullable=False, server_default=""),
        sa.Column("alias", sa.String(255), nullable=False, server_default=""),
        sa.Column("admin_status", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("oper_status", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("speed_bps", sa.BigInteger(), nullable=True),
        sa.Column("in_bps", sa.Float(), nullable=True),
        sa.Column("out_bps", sa.Float(), nullable=True),
        sa.Column("in_errors_per_min", sa.Float(), nullable=True),
        sa.Column("out_errors_per_min", sa.Float(), nullable=True),
        sa.Column("alert_on_down", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("down_alerted_at", TZ, nullable=True),
        sa.Column("last_change_at", TZ, nullable=True),
        sa.Column("updated_at", TZ, nullable=True),
        sa.UniqueConstraint("monitor_id", "if_index", name="uq_network_interfaces_monitor_index"),
    )
    op.create_index("ix_network_interfaces_organization_id", "network_interfaces", ["organization_id"])
    op.create_index("ix_network_interfaces_monitor_id", "network_interfaces", ["monitor_id"])

    op.create_table(
        "network_interface_samples",
        sa.Column("id", BIGID, primary_key=True, autoincrement=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("interface_id", sa.Uuid(), sa.ForeignKey("network_interfaces.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("checked_at", TZ, nullable=False),
        sa.Column("in_bps", sa.Float(), nullable=True),
        sa.Column("out_bps", sa.Float(), nullable=True),
    )
    op.create_index("ix_network_interface_samples_organization_id", "network_interface_samples", ["organization_id"])
    op.create_index("ix_network_interface_samples_checked_at", "network_interface_samples", ["checked_at"])
    op.create_index("ix_network_interface_samples_iface_time", "network_interface_samples",
                    ["interface_id", "checked_at"])


def downgrade() -> None:
    op.drop_table("network_interface_samples")
    op.drop_table("network_interfaces")
    op.drop_table("network_monitor_results")
    op.drop_table("network_monitors")
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # Enum values cannot be dropped; jobs a collector never finished become failed scans.
        op.execute("UPDATE network_scans SET status = 'failed', error_message = 'Cancelled by downgrade' "
                   "WHERE status IN ('pending', 'running')")
    else:
        op.execute("UPDATE network_scans SET status = 'failed' WHERE status IN ('pending', 'running')")
    with op.batch_alter_table("network_scans") as batch:
        batch.drop_index("ix_network_scans_collector_id")
        batch.drop_constraint("fk_network_scans_collector_id", type_="foreignkey")
        batch.drop_column("completed_at")
        batch.drop_column("started_at")
        batch.drop_column("collector_id")
    with op.batch_alter_table("endpoint_devices") as batch:
        batch.drop_column("collector_enabled")
