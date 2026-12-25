"""People can delete their own account

Revision ID: x9e5a2c8d6f4
Revises: w8d4f1b7c5e3

* users.deleted_at: set on the empty row that stays behind, so shared records keep a valid author.
* forensic_append_only(): the custody log and case notes stay append-only, with one exception. Rows may be
  deleted together with their whole organization, inside a transaction that names that organization.
  Changing rows, deleting single ones and TRUNCATE stay blocked.

Downgrading removes the date and the exception. Deleted accounts stay deleted.
"""

import sqlalchemy as sa
from alembic import op

revision = "x9e5a2c8d6f4"
down_revision = "w8d4f1b7c5e3"
branch_labels = None
depends_on = None


STRICT = """
    CREATE OR REPLACE FUNCTION forensic_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
    END $$
"""
WITH_EXCEPTION = """
    CREATE OR REPLACE FUNCTION forensic_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        IF TG_OP = 'DELETE' THEN
            IF OLD.organization_id::text = current_setting('cyberguard.deleting_organization', true) THEN
                RETURN OLD;
            END IF;
        END IF;
        RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
    END $$
"""


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(WITH_EXCEPTION)
    op.add_column("users", sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(STRICT)
    op.drop_column("users", "deleted_at")
