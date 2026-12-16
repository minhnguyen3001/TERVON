"""Analyses record when a worker claimed them (the queue's per-org round robin uses it).

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-16
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | Sequence[str] | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEX = "ix_analysis_org_id_started_at"


def upgrade() -> None:
    op.add_column("analysis", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
    # claim_next reads max(started_at) per org for every queued row: keep it an index probe.
    op.create_index(_INDEX, "analysis", ["org_id", "started_at"])


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="analysis")
    op.drop_column("analysis", "started_at")
