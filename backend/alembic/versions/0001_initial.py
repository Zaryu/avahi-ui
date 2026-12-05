"""Initial schema for ZeroGate.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-05
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=128), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=True),
        sa.Column("password_hash", sa.Text(), nullable=True),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("auth_source", sa.String(length=32), nullable=False),
        sa.Column("oidc_subject", sa.String(length=255), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username"),
    )
    op.create_index("ix_users_username", "users", ["username"])
    op.create_index("ix_users_oidc_subject", "users", ["oidc_subject"])

    op.create_table(
        "sessions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"])
    op.create_index("ix_sessions_token_hash", "sessions", ["token_hash"])
    op.create_index("ix_sessions_expires_at", "sessions", ["expires_at"])

    op.create_table(
        "oidc_providers",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("issuer_url", sa.String(length=512), nullable=False),
        sa.Column("client_id", sa.String(length=255), nullable=False),
        sa.Column("client_secret_enc", sa.Text(), nullable=True),
        sa.Column("scopes", sa.String(length=255), nullable=False),
        sa.Column("groups_claim", sa.String(length=128), nullable=False),
        sa.Column("admin_groups_json", sa.JSON(), nullable=False),
        sa.Column("viewer_groups_json", sa.JSON(), nullable=False),
        sa.Column("auto_provision", sa.Boolean(), nullable=False),
        sa.Column("disable_local_login", sa.Boolean(), nullable=False),
        sa.Column("verified_admin_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "app_settings",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value_json", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key"),
    )

    op.create_table(
        "mdns_services",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("service_type", sa.String(length=255), nullable=False),
        sa.Column("instance_name", sa.String(length=255), nullable=False),
        sa.Column("domain", sa.String(length=128), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("ipv4", sa.String(length=45), nullable=True),
        sa.Column("ipv6", sa.String(length=64), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("txt_json", sa.JSON(), nullable=False),
        sa.Column("interface", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("announce_count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "service_type",
            "instance_name",
            "domain",
            "interface",
            name="uq_mdns_service_identity",
        ),
    )
    op.create_index("ix_mdns_services_service_type", "mdns_services", ["service_type"])
    op.create_index("ix_mdns_services_instance_name", "mdns_services", ["instance_name"])
    op.create_index("ix_mdns_services_hostname", "mdns_services", ["hostname"])
    op.create_index("ix_mdns_services_interface", "mdns_services", ["interface"])
    op.create_index("ix_mdns_services_last_seen_at", "mdns_services", ["last_seen_at"])
    op.create_index(
        "ix_mdns_services_status_last_seen", "mdns_services", ["status", "last_seen_at"]
    )

    op.create_table(
        "mdns_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("interface", sa.String(length=64), nullable=False),
        sa.Column("src_ip", sa.String(length=64), nullable=True),
        sa.Column("service_type", sa.String(length=255), nullable=True),
        sa.Column("instance_name", sa.String(length=255), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_mdns_events_timestamp", "mdns_events", ["timestamp"])
    op.create_index("ix_mdns_events_event_type", "mdns_events", ["event_type"])
    op.create_index("ix_mdns_events_interface", "mdns_events", ["interface"])
    op.create_index("ix_mdns_events_src_ip", "mdns_events", ["src_ip"])
    op.create_index("ix_mdns_events_service_type", "mdns_events", ["service_type"])
    op.create_index("ix_mdns_events_ts_type", "mdns_events", ["timestamp", "event_type"])
    op.create_index("ix_mdns_events_iface_ts", "mdns_events", ["interface", "timestamp"])

    op.create_table(
        "filter_rules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("source_interfaces_json", sa.JSON(), nullable=False),
        sa.Column("target_interfaces_json", sa.JSON(), nullable=False),
        sa.Column("source_cidrs_json", sa.JSON(), nullable=False),
        sa.Column("service_types_json", sa.JSON(), nullable=False),
        sa.Column("instance_pattern", sa.String(length=255), nullable=True),
        sa.Column("hostname_pattern", sa.String(length=255), nullable=True),
        sa.Column("record_types_json", sa.JSON(), nullable=False),
        sa.Column("ip_version", sa.String(length=8), nullable=False),
        sa.Column("log_matches", sa.Boolean(), nullable=False),
        sa.Column("hit_count", sa.Integer(), nullable=False),
        sa.Column("last_hit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_filter_rules_priority", "filter_rules", ["priority"])

    op.create_table(
        "rule_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rule_id", sa.Integer(), nullable=True),
        sa.Column("rule_name_snapshot", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("matched_default_policy", sa.Boolean(), nullable=False),
        sa.Column("src_interface", sa.String(length=64), nullable=False),
        sa.Column("dst_interfaces_json", sa.JSON(), nullable=False),
        sa.Column("src_ip", sa.String(length=64), nullable=False),
        sa.Column("packet_type", sa.String(length=16), nullable=False),
        sa.Column("service_type", sa.String(length=255), nullable=True),
        sa.Column("record_name", sa.String(length=255), nullable=False),
        sa.Column("record_type", sa.String(length=16), nullable=False),
        sa.Column("repeat_count", sa.Integer(), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["filter_rules.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rule_history_timestamp", "rule_history", ["timestamp"])
    op.create_index("ix_rule_history_action", "rule_history", ["action"])
    op.create_index("ix_rule_history_src_interface", "rule_history", ["src_interface"])
    op.create_index("ix_rule_history_src_ip", "rule_history", ["src_ip"])
    op.create_index("ix_rule_history_service_type", "rule_history", ["service_type"])
    op.create_index("ix_rule_history_ts_action", "rule_history", ["timestamp", "action"])
    op.create_index("ix_rule_history_rule_ts", "rule_history", ["rule_id", "timestamp"])
    op.create_index(
        "ix_rule_history_src_iface_ts", "rule_history", ["src_interface", "timestamp"]
    )

    op.create_table(
        "mdns_metrics_rollup",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("granularity", sa.String(length=8), nullable=False),
        sa.Column("interface", sa.String(length=64), nullable=False),
        sa.Column("service_type", sa.String(length=255), nullable=False),
        sa.Column("queries_count", sa.Integer(), nullable=False),
        sa.Column("responses_count", sa.Integer(), nullable=False),
        sa.Column("allowed_count", sa.Integer(), nullable=False),
        sa.Column("blocked_count", sa.Integer(), nullable=False),
        sa.Column("logged_count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "bucket_start",
            "granularity",
            "interface",
            "service_type",
            name="uq_rollup_bucket",
        ),
    )
    op.create_index("ix_mdns_metrics_rollup_bucket_start", "mdns_metrics_rollup", ["bucket_start"])
    op.create_index("ix_mdns_metrics_rollup_granularity", "mdns_metrics_rollup", ["granularity"])

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), nullable=True),
        sa.Column("actor_username", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_log_timestamp", "audit_log", ["timestamp"])
    op.create_index("ix_audit_log_event_type", "audit_log", ["event_type"])


def downgrade() -> None:
    op.drop_table("audit_log")
    op.drop_table("mdns_metrics_rollup")
    op.drop_table("rule_history")
    op.drop_table("filter_rules")
    op.drop_table("mdns_events")
    op.drop_table("mdns_services")
    op.drop_table("app_settings")
    op.drop_table("oidc_providers")
    op.drop_table("sessions")
    op.drop_table("users")
