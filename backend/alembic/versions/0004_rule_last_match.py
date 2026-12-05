"""Add last_match flag to filter_rules for OPNsense-style rule evaluation.

Revision ID: 0004_rule_last_match
Revises: 0003_multi_interface_repeaters
Create Date: 2026-12-05
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0004_rule_last_match"
down_revision = "0003_multi_interface_repeaters"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "filter_rules",
        sa.Column(
            "last_match",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade() -> None:
    with op.batch_alter_table("filter_rules") as batch_op:
        batch_op.drop_column("last_match")
