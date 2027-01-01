"""deploy notifications

Revision ID: e1a3c5d7f9b0
Revises: d0f2a4b6c8e9
Create Date: 2026-12-30 17:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e1a3c5d7f9b0"
down_revision: str | Sequence[str] | None = "d0f2a4b6c8e9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

EVENTS = ("deploy.stale", "deploy.token_changed", "deploy.token_expiring")


def _postgresql() -> bool:
    # SQLite is only used by tests, with an empty database.
    return op.get_context().dialect.name == "postgresql"


def upgrade() -> None:
    op.add_column("deploy_tokens", sa.Column("stale_notified", sa.String(64), nullable=True))
    op.add_column("deploy_tokens", sa.Column("expiry_notified_days", sa.Integer(), nullable=True))
    if _postgresql():
        # Existing channels get the new events too; otherwise nobody would be told.
        for event in EVENTS:
            op.execute(
                "UPDATE notification_channels"
                f" SET events = (events::jsonb || '[\"{event}\"]'::jsonb)::json"
            )


def downgrade() -> None:
    if _postgresql():
        for event in EVENTS:
            op.execute(
                f"UPDATE notification_channels SET events = (events::jsonb - '{event}')::json"
            )
        op.execute(
            "UPDATE notification_channels SET enabled = false WHERE events::jsonb = '[]'::jsonb"
        )
    with op.batch_alter_table("deploy_tokens") as batch:
        batch.drop_column("expiry_notified_days")
        batch.drop_column("stale_notified")
