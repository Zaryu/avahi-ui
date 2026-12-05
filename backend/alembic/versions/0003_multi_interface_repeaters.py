"""Upgrade interface_repeaters to store multi-interface lists per repeater rule.

Revision ID: 0003_multi_interface_repeaters
Revises: 0002_interface_repeaters
Create Date: 2026-12-05
"""

from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = "0003_multi_interface_repeaters"
down_revision = "0002_interface_repeaters"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    old_rows = (
        conn.execute(
            sa.text(
                "SELECT id, name, description, source_interface, target_interface, "
                "bidirectional, enabled, created_at, updated_at FROM interface_repeaters"
            )
        )
        .mappings()
        .all()
    )

    op.drop_index("ix_interface_repeaters_target_interface", table_name="interface_repeaters")
    op.drop_index("ix_interface_repeaters_source_interface", table_name="interface_repeaters")
    op.drop_table("interface_repeaters")

    op.create_table(
        "interface_repeaters",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("source_interfaces_json", sa.JSON(), nullable=False),
        sa.Column("target_interfaces_json", sa.JSON(), nullable=False),
        sa.Column("bidirectional", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    if old_rows:
        conn.execute(
            sa.text(
                "INSERT INTO interface_repeaters "
                "(id, name, description, source_interfaces_json, target_interfaces_json, "
                "bidirectional, enabled, created_at, updated_at) "
                "VALUES (:id, :name, :description, :src, :dst, :bidir, :en, :ca, :ua)"
            ),
            [
                {
                    "id": row["id"],
                    "name": row["name"],
                    "description": row["description"],
                    "src": json.dumps([row["source_interface"]]),
                    "dst": json.dumps([row["target_interface"]]),
                    "bidir": row["bidirectional"],
                    "en": row["enabled"],
                    "ca": row["created_at"],
                    "ua": row["updated_at"],
                }
                for row in old_rows
            ],
        )


def downgrade() -> None:
    conn = op.get_bind()
    rows = (
        conn.execute(
            sa.text(
                "SELECT id, name, description, source_interfaces_json, target_interfaces_json, "
                "bidirectional, enabled, created_at, updated_at FROM interface_repeaters"
            )
        )
        .mappings()
        .all()
    )

    op.drop_table("interface_repeaters")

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

    seen_pairs: set[tuple[str, str]] = set()
    to_insert: list[dict[str, object]] = []
    for row in rows:
        raw_src = row["source_interfaces_json"]
        raw_dst = row["target_interfaces_json"]
        srcs = json.loads(raw_src) if isinstance(raw_src, str) else list(raw_src or [])
        dsts = json.loads(raw_dst) if isinstance(raw_dst, str) else list(raw_dst or [])
        src = str(srcs[0]) if srcs else "eth0"
        dst = str(dsts[0]) if dsts else "eth1"
        if (src, dst) in seen_pairs:
            continue
        seen_pairs.add((src, dst))
        to_insert.append(
            {
                "id": row["id"],
                "name": row["name"],
                "description": row["description"],
                "src": src,
                "dst": dst,
                "bidir": row["bidirectional"],
                "en": row["enabled"],
                "ca": row["created_at"],
                "ua": row["updated_at"],
            }
        )
    if to_insert:
        conn.execute(
            sa.text(
                "INSERT INTO interface_repeaters "
                "(id, name, description, source_interface, target_interface, "
                "bidirectional, enabled, created_at, updated_at) "
                "VALUES (:id, :name, :description, :src, :dst, :bidir, :en, :ca, :ua)"
            ),
            to_insert,
        )
