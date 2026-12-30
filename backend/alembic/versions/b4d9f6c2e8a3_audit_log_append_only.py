"""The audit log is append-only and can record what the system does by itself

Revision ID: b4d9f6c2e8a3
Revises: a3c8e5b1d7f2

* audit_logs.actor_id may be empty: the system did it.
* Rows cannot be changed or deleted. Two exceptions, each switched on inside one transaction: rows may be deleted
  together with their whole organization, and `details` may be edited to remove the name of a deleted account.
  This stops mistakes and injected statements of the app. The owner of the database can still lift it.

Downgrading removes the protection and deletes the rows without an actor.
"""

import sqlalchemy as sa
from alembic import op

revision = "b4d9f6c2e8a3"
down_revision = "a3c8e5b1d7f2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("audit_logs") as batch:
        batch.alter_column("actor_id", existing_type=sa.Uuid(), nullable=True)
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
            CREATE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    IF OLD.organization_id::text = current_setting('cyberguard.deleting_organization', true) THEN
                        RETURN OLD;
                    END IF;
                ELSIF TG_OP = 'UPDATE' THEN
                    IF current_setting('cyberguard.removing_personal_data', true) = 'on'
                       AND to_jsonb(NEW) - 'details' = to_jsonb(OLD) - 'details' THEN
                        RETURN NEW;
                    END IF;
                END IF;
                RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
            END $$
        """)
        op.execute("CREATE TRIGGER audit_logs_no_change BEFORE UPDATE OR DELETE ON audit_logs "
                   "FOR EACH ROW EXECUTE FUNCTION audit_append_only()")
        op.execute("CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs "
                   "FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only()")
    else:
        for action in ("UPDATE", "DELETE"):
            op.execute(f"CREATE TRIGGER audit_logs_no_{action.lower()} BEFORE {action} ON audit_logs "
                       "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER audit_logs_no_change ON audit_logs")
        op.execute("DROP TRIGGER audit_logs_no_truncate ON audit_logs")
        op.execute("DROP FUNCTION audit_append_only()")
    else:
        op.execute("DROP TRIGGER audit_logs_no_update")
        op.execute("DROP TRIGGER audit_logs_no_delete")
    op.execute("DELETE FROM audit_logs WHERE actor_id IS NULL")
    with op.batch_alter_table("audit_logs") as batch:
        batch.alter_column("actor_id", existing_type=sa.Uuid(), nullable=False)
