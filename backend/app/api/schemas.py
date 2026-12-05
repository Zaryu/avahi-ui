"""Pydantic v2 request and response schemas for REST API v1."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str | None
    role: Literal["admin", "viewer"]
    auth_source: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None


class SetupRequest(BaseModel):
    bootstrap_token: str = Field(min_length=1, max_length=256)
    username: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    password: str = Field(min_length=10, max_length=256)
    email: str | None = Field(default=None, max_length=255)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class AuthStatusOut(BaseModel):
    setup_required: bool
    local_login_enabled: bool
    oidc_enabled: bool
    oidc_display_name: str


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    password: str = Field(min_length=10, max_length=256)
    email: str | None = Field(default=None, max_length=255)
    role: Literal["admin", "viewer"] = "viewer"


class UpdateUserRequest(BaseModel):
    email: str | None = Field(default=None, max_length=255)
    role: Literal["admin", "viewer"] | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=10, max_length=256)


class AvahiConfigUpdateRequest(BaseModel):
    sections: dict[str, dict[str, str]]
    reload_service: bool = True


class StaticServiceUpsertRequest(BaseModel):
    slug: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    raw_xml: str | None = None
    name: str | None = None
    replace_wildcards: Literal["yes", "no"] = "yes"
    services: list[dict[str, Any]] | None = None


class StaticHostItem(BaseModel):
    ip: str
    hostname: str


class StaticHostsUpdateRequest(BaseModel):
    hosts: list[StaticHostItem]


class RuleBase(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=1000)
    enabled: bool = True
    priority: int | None = Field(default=None, ge=1, le=100000)
    action: Literal["allow", "block", "log_only"] = "allow"
    source_interfaces: list[str] = Field(default_factory=list)
    target_interfaces: list[str] = Field(default_factory=list)
    source_cidrs: list[str] = Field(default_factory=list)
    service_types: list[str] = Field(default_factory=list)
    instance_pattern: str | None = Field(default=None, max_length=255)
    hostname_pattern: str | None = Field(default=None, max_length=255)
    record_types: list[str] = Field(default_factory=list)
    ip_version: Literal["any", "ipv4", "ipv6"] = "any"
    log_matches: bool = True
    last_match: bool = False


class RuleCreateRequest(RuleBase):
    pass


class RuleUpdateRequest(RuleBase):
    pass


class RuleOut(BaseModel):
    id: int
    name: str
    description: str
    enabled: bool
    priority: int
    action: str
    source_interfaces: list[str]
    target_interfaces: list[str]
    source_cidrs: list[str]
    service_types: list[str]
    instance_pattern: str | None
    hostname_pattern: str | None
    record_types: list[str]
    ip_version: str
    log_matches: bool
    last_match: bool = False
    hit_count: int
    last_hit_at: datetime | None
    created_at: datetime
    updated_at: datetime


class RuleReorderRequest(BaseModel):
    rule_ids: list[int] = Field(min_length=1)


class RuleSimulateRequest(BaseModel):
    src_interface: str = Field(min_length=1, max_length=64)
    dst_interface: str = Field(min_length=1, max_length=64)
    src_ip: str = Field(min_length=1, max_length=64)
    packet_type: Literal["query", "response"] = "query"
    service_type: str | None = None
    instance_name: str | None = None
    hostname: str | None = None
    record_type: str = "PTR"


class FilterSettingsUpdateRequest(BaseModel):
    filter_mode: Literal["policy_reflector", "native_avahi"]
    default_policy: Literal["allow", "block"]
    sync_avahi_config: bool = True


class RepeaterBase(BaseModel):
    name: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=500)
    source_interfaces: list[str] = Field(default_factory=list)
    target_interfaces: list[str] = Field(default_factory=list)
    source_interface: str | None = Field(default=None, max_length=64)
    target_interface: str | None = Field(default=None, max_length=64)
    bidirectional: bool = True
    enabled: bool = True

    @model_validator(mode="after")
    def _merge_legacy_single_fields(self) -> RepeaterBase:
        if not self.source_interfaces and self.source_interface:
            self.source_interfaces = [self.source_interface]
        if not self.target_interfaces and self.target_interface:
            self.target_interfaces = [self.target_interface]
        return self


class RepeaterCreateRequest(RepeaterBase):
    pass


class RepeaterUpdateRequest(RepeaterBase):
    pass


class RepeaterOut(BaseModel):
    id: int
    name: str
    description: str
    source_interfaces: list[str]
    target_interfaces: list[str]
    bidirectional: bool
    enabled: bool
    created_at: datetime
    updated_at: datetime


class OidcSettingsOut(BaseModel):
    enabled: bool
    display_name: str
    issuer_url: str
    client_id: str
    has_client_secret: bool
    scopes: str
    groups_claim: str
    admin_groups: list[str]
    viewer_groups: list[str]
    auto_provision: bool
    disable_local_login: bool
    verified_admin_login_at: datetime | None
    redirect_uri_hint: str | None = None


class OidcSettingsUpdateRequest(BaseModel):
    enabled: bool
    display_name: str = Field(default="OIDC SSO", min_length=1, max_length=128)
    issuer_url: str = Field(default="", max_length=512)
    client_id: str = Field(default="", max_length=255)
    client_secret: str | None = Field(default=None, max_length=512)
    clear_client_secret: bool = False
    scopes: str = Field(default="openid profile email", max_length=255)
    groups_claim: str = Field(default="groups", max_length=128)
    admin_groups: list[str] = Field(default_factory=list)
    viewer_groups: list[str] = Field(default_factory=list)
    auto_provision: bool = True
    disable_local_login: bool = False


class OidcTestRequest(BaseModel):
    issuer_url: str = Field(min_length=1, max_length=512)


class RetentionSettingsUpdateRequest(BaseModel):
    raw_events_days: int = Field(ge=1, le=3650)
    rollup_1m_days: int = Field(ge=1, le=365)
    rollup_1h_days: int = Field(ge=1, le=3650)
    audit_logs_days: int = Field(ge=1, le=3650)
    rule_dedup_window_seconds: int = Field(ge=1, le=300)


class WebUiSettingsOut(BaseModel):
    bind_all: bool
    interfaces: list[str]
    allow_loopback: bool
    port: int
    env_host: str
    managed_by_server: bool
    active_bindings: list[str]
    active_interfaces: list[str]
    warnings: list[str]
    current_request_ip: str | None = None
    current_request_interface: str | None = None
    rebind_scheduled: bool = False
    restart_required: bool = False


class WebUiSettingsUpdateRequest(BaseModel):
    bind_all: bool = True
    interfaces: list[str] = Field(default_factory=list)
    allow_loopback: bool = True
