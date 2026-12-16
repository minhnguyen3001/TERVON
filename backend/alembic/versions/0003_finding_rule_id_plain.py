"""Findings carry a rule id and a plain-words summary (both optional).

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-16
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("finding", sa.Column("rule_id", sa.String(length=64), nullable=True))
    op.add_column("finding", sa.Column("plain", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("finding", "plain")
    op.drop_column("finding", "rule_id")
