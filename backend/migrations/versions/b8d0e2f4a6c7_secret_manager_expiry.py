"""secret manager expiry

Revision ID: b8d0e2f4a6c7
Revises: a7b9c1d3e5f6
Create Date: 2026-12-27 14:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b8d0e2f4a6c7"
down_revision: str | Sequence[str] | None = "a7b9c1d3e5f6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _postgresql() -> bool:
    # SQLite is only used by tests, with an empty database.
    return op.get_context().dialect.name == "postgresql"


def upgrade() -> None:
    op.add_column("secret_managers", sa.Column("expires_on", sa.Date(), nullable=True))
    op.add_column("secret_managers", sa.Column("expiry_notified_days", sa.Integer(), nullable=True))
    if _postgresql():
        # Existing channels get the new event too; otherwise nobody would be reminded.
        op.execute(
            "UPDATE notification_channels"
            " SET events = (events::jsonb || '[\"secret_manager.expiring\"]'::jsonb)::json"
        )


def downgrade() -> None:
    if _postgresql():
        op.execute(
            "UPDATE notification_channels"
            " SET events = (events::jsonb - 'secret_manager.expiring')::json"
        )
        op.execute(
            "UPDATE notification_channels SET enabled = false WHERE events::jsonb = '[]'::jsonb"
        )
    with op.batch_alter_table("secret_managers") as batch:
        batch.drop_column("expiry_notified_days")
        batch.drop_column("expires_on")
