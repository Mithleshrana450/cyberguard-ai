"""Threat intel: multi-provider lookup fields and the IOC store (Phase 4.4)

Revision ID: n8a4c7e5f0b3
Revises: m7f3b6d4e9a2

Backfill: every (organization, type, value) whose latest lookup was malicious
becomes an `iocs` row (source "lookup", expiry per type from that lookup), so
the SIEM indicator rule keeps matching what it matched before.
"""

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa
from alembic import op

revision = "n8a4c7e5f0b3"
down_revision = "m7f3b6d4e9a2"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
TTL_DAYS = {"ip": 30, "domain": 90, "url": 90, "hash": None}


def upgrade() -> None:
    with op.batch_alter_table("threat_lookups") as batch:
        batch.add_column(sa.Column("score", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("confidence", sa.String(10), nullable=False, server_default=""))
        batch.add_column(sa.Column("providers", sa.Text(), nullable=False, server_default="[]"))

    iocs = op.create_table(
        "iocs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ioc_type", sa.String(10), nullable=False),
        sa.Column("value", sa.String(2048), nullable=False),
        sa.Column("value_key", sa.String(64), nullable=False),
        sa.Column("verdict", sa.String(12), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("confidence", sa.String(10), nullable=False, server_default=""),
        sa.Column("source", sa.String(20), nullable=False, server_default="manual"),
        sa.Column("tags", sa.String(500), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("on_watchlist", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("expires_at", TZ, nullable=True),
        sa.Column("hit_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_hit_at", TZ, nullable=True),
        sa.Column("last_checked_at", TZ, nullable=True),
        sa.Column("last_lookup_id", sa.Uuid(), sa.ForeignKey("threat_lookups.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", TZ, nullable=True),
        sa.Column("updated_at", TZ, nullable=True),
        sa.UniqueConstraint("organization_id", "value_key", name="uq_iocs_org_value"),
    )
    op.create_index("ix_iocs_organization_id", "iocs", ["organization_id"])
    op.create_index("ix_iocs_verdict", "iocs", ["verdict"])

    bind = op.get_bind()
    lookups = sa.table(
        "threat_lookups", sa.column("id", sa.Uuid()), sa.column("organization_id", sa.Uuid()),
        sa.column("user_id", sa.Uuid()), sa.column("lookup_type", sa.String()), sa.column("query_value", sa.String()),
        sa.column("verdict", sa.String()), sa.column("created_at", TZ),
    )
    latest = {}
    rows = bind.execute(sa.select(lookups).where(lookups.c.organization_id.isnot(None))
                        .order_by(lookups.c.created_at)).fetchall()
    for r in rows:
        latest[(r.organization_id, str(r.lookup_type), r.query_value)] = r  # later rows win
    now = datetime.now(timezone.utc)
    out = []
    for (org_id, ltype, value), r in latest.items():
        ltype = getattr(r.lookup_type, "value", ltype).lower()
        if str(getattr(r.verdict, "value", r.verdict)).lower() != "malicious":
            continue
        created = r.created_at or now
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        ttl = TTL_DAYS.get(ltype)
        out.append({
            "id": uuid.uuid4(), "organization_id": org_id, "ioc_type": ltype, "value": value,
            "value_key": hashlib.sha256(f"{ltype}:{value}".encode()).hexdigest(), "verdict": "malicious",
            "score": 70, "confidence": "", "source": "lookup", "tags": "", "description": "",
            "on_watchlist": False, "expires_at": created + timedelta(days=ttl) if ttl else None, "hit_count": 0,
            "last_checked_at": created, "last_lookup_id": r.id, "created_by": r.user_id,
            "created_at": created, "updated_at": now,
        })
    if out:
        op.bulk_insert(iocs, out)


def downgrade() -> None:
    op.drop_table("iocs")
    with op.batch_alter_table("threat_lookups") as batch:
        batch.drop_column("providers")
        batch.drop_column("confidence")
        batch.drop_column("score")
