"""Demo orgs must expire; index the expiry and rate-window columns that purge scans.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-15
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEXES = [
    ("organization", "expires_at"),
    ("auth_session", "expires_at"),
    ("rate_limit", "window_start"),
]


def upgrade() -> None:
    op.create_check_constraint(
        op.f("ck_organization_demo_expires"),
        "organization",
        "kind <> 'demo' OR expires_at IS NOT NULL",
    )
    for table, column in _INDEXES:
        op.create_index(op.f(f"ix_{table}_{column}"), table, [column])


def downgrade() -> None:
    for table, column in reversed(_INDEXES):
        op.drop_index(op.f(f"ix_{table}_{column}"), table_name=table)
    op.drop_constraint(op.f("ck_organization_demo_expires"), "organization", type_="check")
