"""Phishing analysis details (Phase 4.7)

Revision ID: r3e8a2c9d4f7
Revises: q2d7f1b8c3e6

* phishing_analyses.details_json: authentication, links, attachment metadata (null for older analyses)
"""

import sqlalchemy as sa
from alembic import op

revision = "r3e8a2c9d4f7"
down_revision = "q2d7f1b8c3e6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("phishing_analyses", sa.Column("details_json", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("phishing_analyses") as batch:
        batch.drop_column("details_json")
