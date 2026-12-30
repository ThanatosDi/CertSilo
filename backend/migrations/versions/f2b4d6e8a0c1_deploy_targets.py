"""deploy targets

Revision ID: f2b4d6e8a0c1
Revises: e1a3c5d7f9b0
Create Date: 2026-12-30 18:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f2b4d6e8a0c1"
down_revision: str | Sequence[str] | None = "e1a3c5d7f9b0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

EVENT = "deploy.target_changed"


def _postgresql() -> bool:
    # SQLite is only used by tests, with an empty database.
    return op.get_context().dialect.name == "postgresql"


def upgrade() -> None:
    op.create_table(
        "deploy_targets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("certificate_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("host", sa.String(253), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(32), nullable=False),
        sa.Column("host_key", sa.Text(), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("private_key_ciphertext", sa.Text(), nullable=False),
        sa.Column("enabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("reported_fingerprint", sa.String(64), nullable=True),
        sa.Column("stale_notified", sa.String(64), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["certificate_id"], ["certificates.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("certificate_id", "name", name="uq_deploy_targets_certificate_id_name"),
    )
    if _postgresql():
        # Existing channels get the new event too; otherwise nobody would be told.
        op.execute(
            "UPDATE notification_channels"
            f" SET events = (events::jsonb || '[\"{EVENT}\"]'::jsonb)::json"
        )


def downgrade() -> None:
    if _postgresql():
        op.execute(f"UPDATE notification_channels SET events = (events::jsonb - '{EVENT}')::json")
        op.execute(
            "UPDATE notification_channels SET enabled = false WHERE events::jsonb = '[]'::jsonb"
        )
    op.drop_table("deploy_targets")
