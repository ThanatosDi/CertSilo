"""certificate fingerprint and time of issuance

Revision ID: c9e1f3a5b7d8
Revises: b8d0e2f4a6c7
Create Date: 2026-12-30 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c9e1f3a5b7d8"
down_revision: str | Sequence[str] | None = "b8d0e2f4a6c7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Filled in from the files when the API starts (certsilo.issued).
    op.add_column("certificates", sa.Column("fingerprint", sa.String(64), nullable=True))
    op.add_column("certificates", sa.Column("issued_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("certificates") as batch:
        batch.drop_column("issued_at")
        batch.drop_column("fingerprint")
