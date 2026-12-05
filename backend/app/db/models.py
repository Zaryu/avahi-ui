"""SQLAlchemy ORM models matching the 10-table SQLite WAL schema."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base, UtcDateTime, utcnow


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="viewer")
    auth_source: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    oidc_subject: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow
    )
    last_login_at: Mapped[datetime | None] = mapped_column(UtcDateTime(), nullable=True)

    sessions: Mapped[list[Session]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, index=True
    )
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow
    )
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime(), nullable=True)

    user: Mapped[User] = relationship(back_populates="sessions")


class OidcProvider(Base):
    __tablename__ = "oidc_providers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False, default="OIDC SSO")
    issuer_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    client_id: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    client_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    scopes: Mapped[str] = mapped_column(
        String(255), nullable=False, default="openid profile email"
    )
    groups_claim: Mapped[str] = mapped_column(String(128), nullable=False, default="groups")
    admin_groups_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    viewer_groups_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    auto_provision: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    disable_local_login: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verified_admin_login_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime(), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, onupdate=utcnow
    )


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[Any] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, onupdate=utcnow
    )


class MdnsService(Base):
    __tablename__ = "mdns_services"
    __table_args__ = (
        UniqueConstraint(
            "service_type",
            "instance_name",
            "domain",
            "interface",
            name="uq_mdns_service_identity",
        ),
        Index("ix_mdns_services_status_last_seen", "status", "last_seen_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    service_type: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    instance_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(128), nullable=False, default="local")
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    ipv4: Mapped[str | None] = mapped_column(String(45), nullable=True)
    ipv6: Mapped[str | None] = mapped_column(String(64), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    txt_json: Mapped[dict[str, str] | list[str]] = mapped_column(JSON, nullable=False, default=list)
    interface: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    announce_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class MdnsEvent(Base):
    __tablename__ = "mdns_events"
    __table_args__ = (
        Index("ix_mdns_events_ts_type", "timestamp", "event_type"),
        Index("ix_mdns_events_iface_ts", "interface", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    interface: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    service_type: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    instance_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class FilterRule(Base):
    __tablename__ = "filter_rules"
    __table_args__ = (Index("ix_filter_rules_priority", "priority"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    action: Mapped[str] = mapped_column(String(16), nullable=False, default="allow")
    source_interfaces_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    target_interfaces_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    source_cidrs_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    service_types_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    instance_pattern: Mapped[str | None] = mapped_column(String(255), nullable=True)
    hostname_pattern: Mapped[str | None] = mapped_column(String(255), nullable=True)
    record_types_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    ip_version: Mapped[str] = mapped_column(String(8), nullable=False, default="any")
    log_matches: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(UtcDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, onupdate=utcnow
    )


class InterfaceRepeater(Base):
    __tablename__ = "interface_repeaters"
    __table_args__ = (
        UniqueConstraint("source_interface", "target_interface", name="uq_repeater_src_dst"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_interface: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_interface: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    bidirectional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, onupdate=utcnow
    )


class RuleHistory(Base):
    __tablename__ = "rule_history"
    __table_args__ = (
        Index("ix_rule_history_ts_action", "timestamp", "action"),
        Index("ix_rule_history_rule_ts", "rule_id", "timestamp"),
        Index("ix_rule_history_src_iface_ts", "src_interface", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, index=True
    )
    rule_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("filter_rules.id", ondelete="SET NULL"), nullable=True
    )
    rule_name_snapshot: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    matched_default_policy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    src_interface: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_interfaces_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    packet_type: Mapped[str] = mapped_column(String(16), nullable=False)
    service_type: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    record_name: Mapped[str] = mapped_column(String(255), nullable=False)
    record_type: Mapped[str] = mapped_column(String(16), nullable=False)
    repeat_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class MdnsMetricsRollup(Base):
    __tablename__ = "mdns_metrics_rollup"
    __table_args__ = (
        UniqueConstraint(
            "bucket_start",
            "granularity",
            "interface",
            "service_type",
            name="uq_rollup_bucket",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket_start: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, index=True
    )
    granularity: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    interface: Mapped[str] = mapped_column(String(64), nullable=False)
    service_type: Mapped[str] = mapped_column(String(255), nullable=False, default="*")
    queries_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    responses_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    allowed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    logged_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        UtcDateTime(), nullable=False, default=utcnow, index=True
    )
    actor_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
