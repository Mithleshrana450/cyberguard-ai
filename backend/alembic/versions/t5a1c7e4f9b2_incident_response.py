"""Incident lifecycle, tasks, timeline, links and playbooks (Phase 4.9a)

Revision ID: t5a1c7e4f9b2
Revises: s4f9b3d1e6a8

* incidents.status: PostgreSQL enum -> VARCHAR with a check, plus four new stages. Existing values are kept.
* incidents: due_at, closure texts, pending closure request
* new tables incident_tasks, incident_events, incident_links, incident_playbooks

Downgrading maps the new stages to the old ones and deletes the new tables.
"""

import sqlalchemy as sa
from alembic import op

revision = "t5a1c7e4f9b2"
down_revision = "s4f9b3d1e6a8"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
STATUSES = ("new", "open", "investigating", "contained", "eradication", "recovery", "resolved", "closed")
TEXTS = ("root_cause", "closing_summary", "lessons_learned")


def _fk(name: str, target: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target), nullable=nullable)


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == "postgresql"
    if postgres:
        op.execute("ALTER TABLE incidents ALTER COLUMN status DROP DEFAULT")
        op.execute("ALTER TABLE incidents ALTER COLUMN status TYPE VARCHAR(16) USING status::text")
        op.execute("DROP TYPE incidentstatus")
        op.create_check_constraint("ck_incidents_status", "incidents", f"status IN {STATUSES}")
    # SQLite stores the column as text without a check, so it already accepts the new stages.
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("due_at", TZ, nullable=True))
        for name in TEXTS:
            batch.add_column(sa.Column(name, sa.Text(), nullable=False, server_default=""))
        batch.add_column(sa.Column("close_requested_by", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("close_requested_at", TZ, nullable=True))
        batch.create_foreign_key("fk_incidents_close_requested_by", "users", ["close_requested_by"], ["id"])

    op.create_table(
        "incident_tasks",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("incident_id", "incidents.id"),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("details", sa.Text(), nullable=False),
        sa.Column("playbook", sa.String(120), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("skip_reason", sa.Text(), nullable=False),
        _fk("assigned_to", "users.id", nullable=True),
        _fk("created_by", "users.id"),
        sa.Column("created_at", TZ, nullable=False),
        _fk("finished_by", "users.id", nullable=True),
        sa.Column("finished_at", TZ, nullable=True),
        sa.CheckConstraint("status IN ('open', 'done', 'skipped')", name="ck_incident_tasks_status"),
    )
    op.create_index("ix_incident_tasks_incident_id", "incident_tasks", ["incident_id"])
    op.create_table(
        "incident_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("incident_id", "incidents.id"),
        _fk("actor_id", "users.id"),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("details", sa.Text(), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
    )
    op.create_index("ix_incident_events_incident_id", "incident_events", ["incident_id"])
    op.create_table(
        "incident_links",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        _fk("incident_id", "incidents.id"),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(300), nullable=False),
        _fk("added_by", "users.id"),
        sa.Column("created_at", TZ, nullable=False),
        sa.UniqueConstraint("incident_id", "kind", "target_id", name="uq_incident_link"),
    )
    op.create_table(
        "incident_playbooks",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "organizations.id"),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("steps_json", sa.Text(), nullable=False),
        _fk("updated_by", "users.id"),
        sa.Column("updated_at", TZ, nullable=False),
        sa.UniqueConstraint("organization_id", "name", name="uq_incident_playbook_name"),
    )


def downgrade() -> None:
    for table in ("incident_playbooks", "incident_links", "incident_events", "incident_tasks"):
        op.drop_table(table)
    with op.batch_alter_table("incidents") as batch:
        batch.drop_constraint("fk_incidents_close_requested_by", type_="foreignkey")
        for name in ("close_requested_at", "close_requested_by", *TEXTS, "due_at"):
            batch.drop_column(name)
    op.execute("UPDATE incidents SET status = 'open' WHERE status = 'new'")
    op.execute("UPDATE incidents SET status = 'investigating' "
               "WHERE status IN ('contained', 'eradication', 'recovery')")
    if op.get_bind().dialect.name == "postgresql":
        op.drop_constraint("ck_incidents_status", "incidents")
        op.execute("CREATE TYPE incidentstatus AS ENUM ('open', 'investigating', 'resolved', 'closed')")
        op.execute("ALTER TABLE incidents ALTER COLUMN status TYPE incidentstatus USING status::incidentstatus")
        op.execute("ALTER TABLE incidents ALTER COLUMN status SET DEFAULT 'open'")
