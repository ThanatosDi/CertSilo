"""user roles

Revision ID: a7b9c1d3e5f6
Revises: f6a8b0c2d4e5
Create Date: 2026-12-27 10:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a7b9c1d3e5f6"
down_revision: str | Sequence[str] | None = "f6a8b0c2d4e5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Until now every user could do everything. No default remains: new users need a role.
    op.add_column(
        "users", sa.Column("role", sa.String(length=20), nullable=False, server_default="admin")
    )
    with op.batch_alter_table("users") as batch:
        batch.alter_column("role", server_default=None)


def downgrade() -> None:
    # Without roles every user can do everything: do not hand that to the restricted ones.
    op.execute("UPDATE users SET is_active = false WHERE role <> 'admin'")
    with op.batch_alter_table("users") as batch:
        batch.drop_column("role")
