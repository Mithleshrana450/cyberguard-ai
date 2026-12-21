"""Phase 2 auth hardening: reset columns, OTP attempt counters, refresh-token families

- Adds users.reset_code / users.reset_expires_at, which were previously only
  created by an ad-hoc ALTER TABLE at app startup and never by a migration.
  (Idempotent: skipped if already present.)
- Adds users.verification_attempts / users.reset_attempts (OTP brute-force limit).
- Adds refresh_tokens.family_id / refresh_tokens.revoked_at (rotation + reuse detection).
- Invalidates any outstanding plaintext verification codes: codes are now stored
  as SHA-256 hashes, so pending users must request a new code.

Revision ID: h2a7c1e9d4b3
Revises: g1b2c3d4e5f6
Create Date: 2026-12-21 12:00:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "h2a7c1e9d4b3"
down_revision = "g1b2c3d4e5f6"
branch_labels = None
depends_on = None


def _columns(table: str) -> set[str]:
    inspector = sa.inspect(op.get_bind())
    return {col["name"] for col in inspector.get_columns(table)}


def _indexes(table: str) -> set[str]:
    inspector = sa.inspect(op.get_bind())
    return {ix["name"] for ix in inspector.get_indexes(table)}


def upgrade() -> None:
    users = _columns("users")
    if "reset_code" not in users:
        op.add_column("users", sa.Column("reset_code", sa.String(length=64), nullable=True))
    if "reset_expires_at" not in users:
        op.add_column("users", sa.Column("reset_expires_at", sa.DateTime(timezone=True), nullable=True))
    if "verification_attempts" not in users:
        op.add_column(
            "users",
            sa.Column("verification_attempts", sa.Integer(), nullable=False, server_default="0"),
        )
    if "reset_attempts" not in users:
        op.add_column("users", sa.Column("reset_attempts", sa.Integer(), nullable=False, server_default="0"))

    tokens = _columns("refresh_tokens")
    if "family_id" not in tokens:
        op.add_column("refresh_tokens", sa.Column("family_id", sa.Uuid(), nullable=True))
    if "revoked_at" not in tokens:
        op.add_column("refresh_tokens", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    if "ix_refresh_tokens_family_id" not in _indexes("refresh_tokens"):
        op.create_index("ix_refresh_tokens_family_id", "refresh_tokens", ["family_id"])

    # Plaintext verification codes can no longer be matched (now hashed).
    op.execute(
        "UPDATE users SET verification_code = NULL, verification_expires_at = NULL "
        "WHERE is_verified = false AND verification_code IS NOT NULL"
    )


def downgrade() -> None:
    op.drop_index("ix_refresh_tokens_family_id", table_name="refresh_tokens")
    op.drop_column("refresh_tokens", "revoked_at")
    op.drop_column("refresh_tokens", "family_id")
    op.drop_column("users", "reset_attempts")
    op.drop_column("users", "verification_attempts")
    # reset_code / reset_expires_at are intentionally kept on downgrade: the
    # pre-Phase-2 app creates them at startup and depends on them.
