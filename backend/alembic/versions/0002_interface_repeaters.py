"""Add interface_repeaters table so mDNS repeating is opt-in per interface pair.

Revision ID: 0002_interface_repeaters
Revises: 0001_initial
Create Date: 2026-12-05
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_interface_repeaters"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "interface_repeaters",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("source_interface", sa.String(length=64), nullable=False),
        sa.Column("target_interface", sa.String(length=64), nullable=False),
        sa.Column("bidirectional", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "source_interface", "target_interface", name="uq_repeater_src_dst"
        ),
    )
    op.create_index(
        "ix_interface_repeaters_source_interface",
        "interface_repeaters",
        ["source_interface"],
    )
    op.create_index(
        "ix_interface_repeaters_target_interface",
        "interface_repeaters",
        ["target_interface"],
    )


def downgrade() -> None:
    op.drop_index("ix_interface_repeaters_target_interface", table_name="interface_repeaters")
    op.drop_index("ix_interface_repeaters_source_interface", table_name="interface_repeaters")
    op.drop_table("interface_repeaters")
