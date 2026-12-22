"""Phase 4.1/4.2: background jobs, scan schedules, vulnerabilities, CISA KEV

Revision ID: l6e2a5c3d8f1
Revises: k5d1f4b2c9e7
Create Date: 2026-12-22 18:00:00.000000

Also adds scans.technologies / scans.checks_run and scan_findings.check_id /
scan_findings.cwe, and the 'dns' and 'fingerprint' values of the PostgreSQL
enum type `findingcategory` (enum values cannot be removed on downgrade;
they are harmless if left).
"""
import sqlalchemy as sa
from alembic import op

revision = "l6e2a5c3d8f1"
down_revision = "k5d1f4b2c9e7"
branch_labels = None
depends_on = None


def _enum(name: str, *values: str, length: int = 20):
    return sa.Enum(*values, name=name, native_enum=False, length=length)


SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("headers", "tls", "robots", "disclosure", "dns", "fingerprint")


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # PostgreSQL 12+ allows ADD VALUE inside a transaction as long as the
        # new value is not used in the same transaction (it is not here).
        op.execute("ALTER TYPE findingcategory ADD VALUE IF NOT EXISTS 'dns'")
        op.execute("ALTER TYPE findingcategory ADD VALUE IF NOT EXISTS 'fingerprint'")

    op.add_column("scans", sa.Column("technologies", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("checks_run", sa.String(255), nullable=True))
    op.add_column("scan_findings", sa.Column("check_id", sa.String(120), nullable=True))
    op.add_column("scan_findings", sa.Column("cwe", sa.String(20), nullable=True))

    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_url", sa.String(2048), nullable=False),
        sa.Column("frequency", _enum("schedulefrequency", "daily", "weekly", "monthly"), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_job_id", sa.Uuid(), nullable=True),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_scan_schedules_organization_id", "scan_schedules", ["organization_id"])
    op.create_index("ix_scan_schedules_asset_id", "scan_schedules", ["asset_id"])
    op.create_index("ix_scan_schedules_next_run_at", "scan_schedules", ["next_run_at"])

    op.create_table(
        "jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", _enum("jobkind", "scan"), nullable=False),
        sa.Column("status", _enum("jobstatus", "queued", "running", "succeeded", "failed", "cancelled"), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("message", sa.String(255), nullable=False, server_default=""),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("scan_id", sa.Uuid(), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("schedule_id", sa.Uuid(), sa.ForeignKey("scan_schedules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_jobs_organization_id", "jobs", ["organization_id"])
    op.create_index("ix_jobs_status", "jobs", ["status"])
    op.create_index("ix_jobs_created_at", "jobs", ["created_at"])

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("check_id", sa.String(120), nullable=False, server_default=""),
        sa.Column("source", _enum("vulnsource", "scanner", "manual"), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("recommendation", sa.Text(), nullable=False, server_default=""),
        sa.Column("category", _enum("vulncategory", *CATEGORIES), nullable=True),
        sa.Column("severity", _enum("vulnseverity", *SEVERITIES), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cve_ids", sa.String(500), nullable=False, server_default=""),
        sa.Column("cwe", sa.String(20), nullable=False, server_default=""),
        sa.Column("known_exploited", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", _enum("vulnstatus", "open", "in_progress", "fixed", "verified", "accepted_risk",
                                  "false_positive"), nullable=False),
        sa.Column("assignee_member_id", sa.Uuid(), sa.ForeignKey("organization_members.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status_reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("accepted_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("occurrences", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_scan_id", sa.Uuid(), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "fingerprint", name="uq_vuln_org_fingerprint"),
    )
    op.create_index("ix_vulnerabilities_organization_id", "vulnerabilities", ["organization_id"])
    op.create_index("ix_vulnerabilities_asset_id", "vulnerabilities", ["asset_id"])
    op.create_index("ix_vulnerabilities_status", "vulnerabilities", ["status"])
    op.create_index("ix_vulnerabilities_severity", "vulnerabilities", ["severity"])

    op.create_table(
        "vulnerability_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("event", sa.String(40), nullable=False),
        sa.Column("from_status", sa.String(20), nullable=True),
        sa.Column("to_status", sa.String(20), nullable=True),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column("scan_id", sa.Uuid(), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_vulnerability_events_organization_id", "vulnerability_events", ["organization_id"])
    op.create_index("ix_vulnerability_events_vulnerability_id", "vulnerability_events", ["vulnerability_id"])

    op.create_table(
        "kev_entries",
        sa.Column("cve_id", sa.String(20), primary_key=True),
        sa.Column("vendor", sa.String(200), nullable=False, server_default=""),
        sa.Column("product", sa.String(200), nullable=False, server_default=""),
        sa.Column("name", sa.String(500), nullable=False, server_default=""),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("ransomware_use", sa.String(20), nullable=False, server_default=""),
        sa.Column("synced_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("kev_entries")
    op.drop_index("ix_vulnerability_events_vulnerability_id", table_name="vulnerability_events")
    op.drop_index("ix_vulnerability_events_organization_id", table_name="vulnerability_events")
    op.drop_table("vulnerability_events")
    for ix in ("severity", "status", "asset_id", "organization_id"):
        op.drop_index(f"ix_vulnerabilities_{ix}", table_name="vulnerabilities")
    op.drop_table("vulnerabilities")
    for ix in ("created_at", "status", "organization_id"):
        op.drop_index(f"ix_jobs_{ix}", table_name="jobs")
    op.drop_table("jobs")
    for ix in ("next_run_at", "asset_id", "organization_id"):
        op.drop_index(f"ix_scan_schedules_{ix}", table_name="scan_schedules")
    op.drop_table("scan_schedules")
    with op.batch_alter_table("scan_findings") as batch:
        batch.drop_column("cwe")
        batch.drop_column("check_id")
    with op.batch_alter_table("scans") as batch:
        batch.drop_column("checks_run")
        batch.drop_column("technologies")
