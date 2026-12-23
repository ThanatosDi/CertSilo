"""certificate dry runs, deletable DNS providers

Revision ID: c3d5e7f9a1b2
Revises: b7c1d2e3f4a5
Create Date: 2026-12-23 10:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d5e7f9a1b2"
down_revision: str | Sequence[str] | None = "b7c1d2e3f4a5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("certificates") as batch:
        batch.alter_column("dns_provider_id", existing_type=sa.Uuid(), nullable=True)
        batch.add_column(sa.Column("dry_run_status", sa.String(length=10), nullable=True))
        batch.add_column(sa.Column("dry_run_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("dry_run_error", sa.Text(), nullable=True))


def downgrade() -> None:
    # Fails if a certificate has lost its DNS provider: reassign or delete those rows first.
    with op.batch_alter_table("certificates") as batch:
        batch.drop_column("dry_run_error")
        batch.drop_column("dry_run_at")
        batch.drop_column("dry_run_status")
        batch.alter_column("dns_provider_id", existing_type=sa.Uuid(), nullable=False)
