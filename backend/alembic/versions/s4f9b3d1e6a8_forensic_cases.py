"""Forensic investigations and custody log (Phase 4.8a)

Revision ID: s4f9b3d1e6a8
Revises: r3e8a2c9d4f7

* new tables forensic_cases, forensic_case_members, forensic_evidence, forensic_notes, forensic_custody_log
* triggers: forensic_notes and forensic_custody_log refuse UPDATE, DELETE and (PostgreSQL) TRUNCATE

Existing tables and rows are unchanged. Downgrading deletes all cases and their custody logs.
"""

import sqlalchemy as sa
from alembic import op

revision = "s4f9b3d1e6a8"
down_revision = "r3e8a2c9d4f7"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
APPEND_ONLY = ("forensic_custody_log", "forensic_notes")


def _fk(name: str, target: str, nullable: bool = False, **kw) -> sa.Column:
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target, **kw), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "forensic_cases",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        _fk("lead_user_id", "users.id"),
        _fk("incident_id", "incidents.id", nullable=True, ondelete="SET NULL"),
        _fk("created_by", "users.id"),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("updated_at", TZ, nullable=False),
        sa.Column("closed_at", TZ, nullable=True),
        sa.Column("closing_summary", sa.Text(), nullable=False),
        sa.Column("custody_count", sa.Integer(), nullable=False),
        sa.Column("custody_head", sa.String(64), nullable=False),
        sa.UniqueConstraint("organization_id", "number", name="uq_forensic_case_org_number"),
        sa.CheckConstraint("status IN ('open', 'on_hold', 'closed')", name="ck_forensic_cases_status"),
    )
    op.create_index("ix_forensic_cases_organization_id", "forensic_cases", ["organization_id"])
    op.create_table(
        "forensic_case_members",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("case_id", "forensic_cases.id"),
        _fk("user_id", "users.id"),
        sa.Column("added_at", TZ, nullable=False),
        sa.UniqueConstraint("case_id", "user_id", name="uq_forensic_case_member"),
    )
    op.create_index("ix_forensic_case_members_user_id", "forensic_case_members", ["user_id"])
    op.create_table(
        "forensic_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("case_id", "forensic_cases.id"),
        sa.Column("record_id", sa.Uuid(), sa.ForeignKey("forensics_records.id"), nullable=False, unique=True),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("source", sa.String(300), nullable=False),
        sa.Column("collected_by", sa.String(200), nullable=False),
        sa.Column("collected_at", TZ, nullable=False),
        _fk("custodian_id", "users.id"),
        _fk("added_by", "users.id"),
        sa.Column("added_at", TZ, nullable=False),
        sa.UniqueConstraint("case_id", "number", name="uq_forensic_evidence_case_number"),
    )
    op.create_table(
        "forensic_notes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("case_id", "forensic_cases.id"),
        _fk("author_id", "users.id"),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("event_time", TZ, nullable=True),
        sa.Column("created_at", TZ, nullable=False),
    )
    op.create_index("ix_forensic_notes_case_id", "forensic_notes", ["case_id"])
    op.create_table(
        "forensic_custody_log",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("case_id", "forensic_cases.id"),
        sa.Column("seq", sa.Integer(), nullable=False),
        _fk("evidence_id", "forensic_evidence.id", nullable=True),
        _fk("actor_id", "users.id"),
        sa.Column("actor", sa.String(600), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False),
        sa.Column("occurred_at", TZ, nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False),
        sa.UniqueConstraint("case_id", "seq", name="uq_forensic_custody_case_seq"),
    )

    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute("""
            CREATE FUNCTION forensic_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
            END $$
        """)
        for table in APPEND_ONLY:
            op.execute(f"CREATE TRIGGER {table}_no_change BEFORE UPDATE OR DELETE ON {table} "
                       "FOR EACH ROW EXECUTE FUNCTION forensic_append_only()")
            op.execute(f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
                       "FOR EACH STATEMENT EXECUTE FUNCTION forensic_append_only()")
    elif dialect == "sqlite":
        for table in APPEND_ONLY:
            for action in ("UPDATE", "DELETE"):
                op.execute(f"CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON {table} "
                           f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END")


def downgrade() -> None:
    for table in ("forensic_custody_log", "forensic_notes", "forensic_evidence", "forensic_case_members",
                  "forensic_cases"):
        op.drop_table(table)
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP FUNCTION forensic_append_only()")
