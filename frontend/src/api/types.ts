export type UserRole = "admin" | "viewer";

export interface User {
  id: number;
  username: string;
  email: string | null;
  role: UserRole;
  auth_source: string;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthStatus {
  setup_required: boolean;
  local_login_enabled: boolean;
  oidc_enabled: boolean;
  oidc_display_name: string;
}

export interface AuthSessionResponse {
  user: User;
  csrf_token: string;
}

export interface SessionInfo {
  id: number;
  user_id: number;
  username: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  is_current: boolean;
}

export type TimeRange = "1h" | "6h" | "24h" | "7d" | "30d";
export type FilterMode = "policy_reflector" | "native_avahi";
export type DefaultPolicy = "allow" | "block";

export interface DashboardSummary {
  range: TimeRange;
  avahi: {
    active: boolean;
    active_state: string;
    sub_state: string;
    uptime_seconds: number | null;
    mock_mode: boolean;
  };
  reflector: {
    filter_mode: FilterMode;
    default_policy: DefaultPolicy;
    running: boolean;
    status: string;
    active_repeaters_count: number;
    repeater_interfaces: string[];
    bound_v4_interfaces?: string[];
    bound_v6_interfaces?: string[];
  };
  interfaces_total: number;
  interfaces_usable: number;
  active_services_count: number;
  total_services_count: number;
  queries_count: number;
  responses_count: number;
  allowed_count: number;
  blocked_count: number;
  logged_count: number;
  block_rate_pct: number;
  db_size_bytes: number;
}

export interface TimeseriesPoint {
  bucket: string;
  queries: number;
  responses: number;
  allowed: number;
  blocked: number;
  logged: number;
}

export interface DashboardTimeseries {
  range: TimeRange;
  granularity: string;
  points: TimeseriesPoint[];
}

export interface DashboardBreakdowns {
  top_services: Array<{
    service_type: string;
    total: number;
    allowed: number;
    blocked: number;
  }>;
  by_interface: Array<{
    interface: string;
    queries: number;
    responses: number;
    allowed: number;
    blocked: number;
  }>;
  top_blocked_sources: Array<{
    src_ip: string;
    src_interface: string;
    hits: number;
  }>;
  top_rules: Array<{
    rule_name: string;
    blocked: number;
    allowed: number;
  }>;
}

export interface MdnsStatus {
  daemon: {
    active: boolean;
    active_state: string;
    sub_state: string;
    main_pid: number | null;
    started_at: string | null;
    uptime_seconds: number | null;
    mock_mode: boolean;
  };
  dbus_browser: {
    connected: boolean;
    status: string;
  };
  reflector: {
    filter_mode: FilterMode;
    default_policy: DefaultPolicy;
    running: boolean;
    status: string;
    active_repeaters_count: number;
    repeater_interfaces: string[];
    bound_v4_interfaces?: string[];
    bound_v6_interfaces?: string[];
  };
}

export interface InterfaceInfo {
  name: string;
  index: number;
  operstate: string;
  mac: string | null;
  mtu: number;
  multicast: boolean;
  is_loopback: boolean;
  vlan_id: number | null;
  ipv4_addresses: string[];
  ipv6_addresses: string[];
  is_usable_for_mdns: boolean;
}

export interface AvahiConfigResponse {
  sections: Record<string, Record<string, string>>;
  raw: string;
  path: string;
}

export interface ConfigBackup {
  id: string;
  size_bytes: number;
  created_at: string;
}

export interface LiveMdnsService {
  id: number;
  service_type: string;
  instance_name: string;
  domain: string;
  hostname: string | null;
  ipv4: string | null;
  ipv6: string | null;
  port: number | null;
  txt_records: string[] | Record<string, string>;
  interface: string;
  first_seen_at: string;
  last_seen_at: string;
  status: string;
  announce_count: number;
}

export interface MdnsHistoryItem {
  id: number;
  timestamp: string;
  event_type: string;
  interface: string;
  src_ip: string | null;
  service_type: string | null;
  instance_name: string | null;
  hostname: string | null;
  details: Record<string, unknown>;
}

export interface MdnsHistoryResponse {
  total: number;
  limit: number;
  offset: number;
  items: MdnsHistoryItem[];
}

export interface StaticServiceEntry {
  type: string;
  port: number;
  host_name?: string | null;
  domain_name?: string | null;
  txt_records: string[];
  subtypes?: string[];
}

export interface StaticService {
  id: string;
  filename: string;
  enabled: boolean;
  valid: boolean;
  parse_error: string | null;
  name: string;
  replace_wildcards: "yes" | "no";
  services: StaticServiceEntry[];
  raw_xml: string;
}

export interface StaticServicePreset {
  id: string;
  label: string;
  name: string;
  services: StaticServiceEntry[];
}

export interface StaticHost {
  id?: string;
  ip: string;
  hostname: string;
}

export type RuleAction = "allow" | "block" | "log_only";

export interface FilterRule {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  action: RuleAction;
  source_interfaces: string[];
  target_interfaces: string[];
  source_cidrs: string[];
  service_types: string[];
  instance_pattern: string | null;
  hostname_pattern: string | null;
  record_types: string[];
  ip_version: "any" | "ipv4" | "ipv6";
  log_matches: boolean;
  last_match: boolean;
  hit_count: number;
  last_hit_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RulePayload {
  name: string;
  description: string;
  enabled: boolean;
  priority?: number;
  action: RuleAction;
  source_interfaces: string[];
  target_interfaces: string[];
  source_cidrs: string[];
  service_types: string[];
  instance_pattern: string | null;
  hostname_pattern: string | null;
  record_types: string[];
  ip_version: "any" | "ipv4" | "ipv6";
  log_matches: boolean;
  last_match: boolean;
}

export interface RulePreset extends Omit<RulePayload, "priority" | "enabled"> {
  id: string;
}

export interface InterfaceRepeater {
  id: number;
  name: string;
  description: string;
  source_interfaces: string[];
  target_interfaces: string[];
  bidirectional: boolean;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface RepeaterPayload {
  name: string;
  description: string;
  source_interfaces: string[];
  target_interfaces: string[];
  bidirectional: boolean;
  enabled: boolean;
}

export interface RuleSimulateResult {
  filter_mode: FilterMode;
  default_policy: DefaultPolicy;
  final_action: "allowed" | "blocked";
  matched_rule_id: number | null;
  matched_rule_name: string;
  matched_default_policy: boolean;
  repeater_configured: boolean;
  matched_repeater: {
    id: number;
    name: string;
    bidirectional: boolean;
  } | null;
  logged_rules: Array<{ id: number | null; name: string }>;
  trace: Array<{
    rule_id: number | null;
    rule_name: string;
    priority: number;
    action: string;
    matched: boolean;
    reason: string;
  }>;
}

export interface FilterSettings {
  filter_mode: FilterMode;
  default_policy: DefaultPolicy;
  native_reflect_filters: string[];
  native_warnings: string[];
  active_repeaters_count?: number;
  repeater_interfaces?: string[];
  reflector_status?: string;
}

export type RuleHistoryAction = "allowed" | "blocked" | "logged";

export interface RuleHistoryItem {
  id: number;
  timestamp: string;
  rule_id: number | null;
  rule_name: string;
  action: RuleHistoryAction;
  matched_default_policy: boolean;
  src_interface: string;
  dst_interfaces: string[];
  src_ip: string;
  packet_type: string;
  service_type: string | null;
  record_name: string;
  record_type: string;
  repeat_count: number;
  details: Record<string, unknown>;
}

export interface RuleHistoryResponse {
  total: number;
  limit: number;
  offset: number;
  items: RuleHistoryItem[];
}

export interface OidcSettings {
  enabled: boolean;
  display_name: string;
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  scopes: string;
  groups_claim: string;
  admin_groups: string[];
  viewer_groups: string[];
  auto_provision: boolean;
  disable_local_login: boolean;
  verified_admin_login_at: string | null;
  redirect_uri_hint: string | null;
}

export interface RetentionSettings {
  raw_events_days: number;
  rollup_1m_days: number;
  rollup_1h_days: number;
  audit_logs_days: number;
  rule_dedup_window_seconds: number;
}

export interface WebUiSettings {
  bind_all: boolean;
  interfaces: string[];
  allow_loopback: boolean;
  port: number;
  env_host: string;
  managed_by_server: boolean;
  active_bindings: string[];
  active_interfaces: string[];
  warnings: string[];
  current_request_ip: string | null;
  current_request_interface: string | null;
  rebind_scheduled: boolean;
  restart_required: boolean;
}

export interface WebUiSettingsPayload {
  bind_all: boolean;
  interfaces: string[];
  allow_loopback: boolean;
}

export interface RetentionResponse {
  retention: RetentionSettings;
  stats: {
    db_size_bytes: number;
    mdns_events_count: number;
    rule_history_count: number;
    rollup_count: number;
    audit_logs_count: number;
  };
}

export interface AuditLogsResponse {
  total: number;
  limit: number;
  offset: number;
  items: Array<{
    id: number;
    timestamp: string;
    actor_username: string;
    event_type: string;
    target: string;
    ip_address: string | null;
    details: Record<string, unknown>;
  }>;
}

export interface StreamEvent {
  kind: "mdns_event" | "rule_decision";
  timestamp: string;
  event_type?: string;
  action?: RuleHistoryAction;
  rule_name?: string;
  interface?: string;
  src_interface?: string;
  dst_interfaces?: string[];
  src_ip?: string | null;
  service_type?: string | null;
  instance_name?: string | null;
  record_name?: string;
  record_type?: string;
  packet_type?: string;
  record_types?: string[];
  repeat_count?: number;
}
