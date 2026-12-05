import type {
  AuditLogsResponse,
  AuthSessionResponse,
  AuthStatus,
  AvahiConfigResponse,
  ConfigBackup,
  DashboardBreakdowns,
  DashboardSummary,
  DashboardTimeseries,
  FilterRule,
  FilterSettings,
  InterfaceInfo,
  InterfaceRepeater,
  LiveMdnsService,
  MdnsHistoryResponse,
  MdnsStatus,
  OidcSettings,
  RepeaterPayload,
  RetentionResponse,
  RetentionSettings,
  RuleHistoryResponse,
  RulePayload,
  RulePreset,
  RuleSimulateResult,
  SessionInfo,
  StaticHost,
  StaticService,
  StaticServicePreset,
  TimeRange,
  User,
  UserRole,
  WebUiSettings,
  WebUiSettingsPayload,
} from "./types";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

let memoryCsrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  memoryCsrfToken = token;
}

export function getCsrfToken(): string | null {
  if (typeof document !== "undefined") {
    const match = document.cookie
      .split("; ")
      .find((part) => part.startsWith("avahi_ui_csrf="));
    if (match) {
      return decodeURIComponent(match.split("=").slice(1).join("="));
    }
  }
  return memoryCsrfToken;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const res = await fetch(`/api/v1${path}`, {
    ...options,
    method,
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (typeof data?.detail === "string") {
        detail = data.detail;
      } else if (Array.isArray(data?.detail)) {
        detail = data.detail.map((item: { msg?: string }) => item.msg || "").join("; ");
      }
    } catch {
      // Ignore non-JSON error body
    }
    throw new ApiError(detail, res.status);
  }

  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      sp.set(key, String(value));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

export const api = {
  // Auth
  getAuthStatus: () => apiFetch<AuthStatus>("/auth/status"),
  getMe: () => apiFetch<AuthSessionResponse>("/auth/me"),
  setup: (payload: {
    bootstrap_token: string;
    username: string;
    password: string;
    email?: string;
  }) =>
    apiFetch<AuthSessionResponse>("/auth/setup", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  login: (payload: { username: string; password: string }) =>
    apiFetch<AuthSessionResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  logout: () => apiFetch<{ ok: boolean }>("/auth/logout", { method: "POST" }),

  // Users & Sessions
  listUsers: () => apiFetch<User[]>("/users"),
  createUser: (payload: {
    username: string;
    password: string;
    email?: string;
    role: UserRole;
  }) => apiFetch<User>("/users", { method: "POST", body: JSON.stringify(payload) }),
  updateUser: (
    userId: number,
    payload: { email?: string; role?: UserRole; is_active?: boolean; password?: string }
  ) =>
    apiFetch<User>(`/users/${userId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteUser: (userId: number) =>
    apiFetch<{ ok: boolean }>(`/users/${userId}`, { method: "DELETE" }),
  listSessions: () => apiFetch<SessionInfo[]>("/sessions"),
  revokeSession: (sessionId: number) =>
    apiFetch<{ ok: boolean }>(`/sessions/${sessionId}`, { method: "DELETE" }),

  // Dashboard
  getDashboardSummary: (range: TimeRange) =>
    apiFetch<DashboardSummary>(`/dashboard/summary?range=${range}`),
  getDashboardTimeseries: (range: TimeRange) =>
    apiFetch<DashboardTimeseries>(`/dashboard/timeseries?range=${range}`),
  getDashboardBreakdowns: (range: TimeRange) =>
    apiFetch<DashboardBreakdowns>(`/dashboard/breakdowns?range=${range}`),

  // mDNS
  getMdnsStatus: () => apiFetch<MdnsStatus>("/mdns/status"),
  controlAvahiService: (action: "start" | "stop" | "restart" | "reload") =>
    apiFetch<{ ok: boolean; action: string; stdout: string }>(
      `/mdns/service/${action}`,
      { method: "POST" }
    ),
  getAvahiLogs: (lines = 120) =>
    apiFetch<{ lines: string[] }>(`/mdns/logs?lines=${lines}`),
  listInterfaces: () => apiFetch<InterfaceInfo[]>("/mdns/interfaces"),
  getAvahiConfig: () => apiFetch<AvahiConfigResponse>("/mdns/config"),
  diffAvahiConfig: (sections: Record<string, Record<string, string>>) =>
    apiFetch<{ raw: string; diff: string }>("/mdns/config/diff", {
      method: "POST",
      body: JSON.stringify({ sections }),
    }),
  updateAvahiConfig: (
    sections: Record<string, Record<string, string>>,
    reloadService = true
  ) =>
    apiFetch<{ backup_id: string; diff: string; raw: string; sections: Record<string, Record<string, string>> }>(
      "/mdns/config",
      {
        method: "PUT",
        body: JSON.stringify({ sections, reload_service: reloadService }),
      }
    ),
  listConfigBackups: () => apiFetch<ConfigBackup[]>("/mdns/config/backups"),
  rollbackConfig: (backupId: string) =>
    apiFetch<{ backup_id: string; raw: string }>(`/mdns/config/rollback/${backupId}`, {
      method: "POST",
    }),
  listLiveServices: (params: {
    status?: string;
    interface?: string;
    service_type?: string;
    q?: string;
  }) => apiFetch<LiveMdnsService[]>(`/mdns/services/live${buildQuery(params)}`),
  listMdnsHistory: (params: {
    event_type?: string;
    interface?: string;
    service_type?: string;
    q?: string;
    limit?: number;
    offset?: number;
  }) => apiFetch<MdnsHistoryResponse>(`/mdns/history${buildQuery(params)}`),
  getStaticServicePresets: () =>
    apiFetch<StaticServicePreset[]>("/mdns/static-services/presets"),
  listStaticServices: () => apiFetch<StaticService[]>("/mdns/static-services"),
  saveStaticService: (
    payload: {
      slug: string;
      enabled: boolean;
      raw_xml?: string;
      name?: string;
      services?: unknown[];
    },
    isUpdate = false
  ) =>
    apiFetch<StaticService>(
      isUpdate ? `/mdns/static-services/${payload.slug}` : "/mdns/static-services",
      {
        method: isUpdate ? "PUT" : "POST",
        body: JSON.stringify(payload),
      }
    ),
  deleteStaticService: (slug: string) =>
    apiFetch<{ ok: boolean }>(`/mdns/static-services/${slug}`, { method: "DELETE" }),
  listStaticHosts: () => apiFetch<StaticHost[]>("/mdns/static-hosts"),
  saveStaticHosts: (hosts: StaticHost[]) =>
    apiFetch<StaticHost[]>("/mdns/static-hosts", {
      method: "PUT",
      body: JSON.stringify({ hosts: hosts.map(({ ip, hostname }) => ({ ip, hostname })) }),
    }),

  // Repeaters, Rules & Rule History
  listRepeaters: () => apiFetch<InterfaceRepeater[]>("/repeaters"),
  createRepeater: (payload: RepeaterPayload) =>
    apiFetch<InterfaceRepeater>("/repeaters", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateRepeater: (repeaterId: number, payload: RepeaterPayload) =>
    apiFetch<InterfaceRepeater>(`/repeaters/${repeaterId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteRepeater: (repeaterId: number) =>
    apiFetch<{ ok: boolean }>(`/repeaters/${repeaterId}`, { method: "DELETE" }),
  listRules: () => apiFetch<FilterRule[]>("/rules"),
  getRulePresets: () => apiFetch<RulePreset[]>("/rules/presets"),
  createRule: (payload: RulePayload) =>
    apiFetch<FilterRule>("/rules", { method: "POST", body: JSON.stringify(payload) }),
  updateRule: (ruleId: number, payload: RulePayload) =>
    apiFetch<FilterRule>(`/rules/${ruleId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteRule: (ruleId: number) =>
    apiFetch<{ ok: boolean }>(`/rules/${ruleId}`, { method: "DELETE" }),
  reorderRules: (ruleIds: number[]) =>
    apiFetch<FilterRule[]>("/rules/reorder", {
      method: "POST",
      body: JSON.stringify({ rule_ids: ruleIds }),
    }),
  simulateRule: (payload: {
    src_interface: string;
    dst_interface: string;
    src_ip: string;
    packet_type?: "query" | "response";
    service_type?: string;
    instance_name?: string;
    hostname?: string;
    record_type?: string;
  }) =>
    apiFetch<RuleSimulateResult>("/rules/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getFilterSettings: () => apiFetch<FilterSettings>("/rules/settings"),
  updateFilterSettings: (payload: {
    filter_mode: "policy_reflector" | "native_avahi";
    default_policy: "allow" | "block";
    sync_avahi_config?: boolean;
  }) =>
    apiFetch<FilterSettings>("/rules/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listRuleHistory: (params: {
    action?: string;
    rule_id?: number;
    src_interface?: string;
    dst_interface?: string;
    src_ip?: string;
    service_type?: string;
    q?: string;
    limit?: number;
    offset?: number;
  }) => apiFetch<RuleHistoryResponse>(`/rule-history${buildQuery(params)}`),

  // Settings & Audit
  getOidcSettings: () => apiFetch<OidcSettings>("/settings/oidc"),
  updateOidcSettings: (payload: {
    enabled: boolean;
    display_name: string;
    issuer_url: string;
    client_id: string;
    client_secret?: string;
    clear_client_secret?: boolean;
    scopes: string;
    groups_claim: string;
    admin_groups: string[];
    viewer_groups: string[];
    auto_provision: boolean;
    disable_local_login: boolean;
  }) =>
    apiFetch<OidcSettings>("/settings/oidc", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testOidcDiscovery: (issuerUrl: string) =>
    apiFetch<{
      ok: boolean;
      issuer: string;
      authorization_endpoint: string;
      token_endpoint: string;
      jwks_uri: string;
    }>("/settings/oidc/test-discovery", {
      method: "POST",
      body: JSON.stringify({ issuer_url: issuerUrl }),
    }),
  getRetention: () => apiFetch<RetentionResponse>("/settings/retention"),
  updateRetention: (payload: RetentionSettings) =>
    apiFetch<{ retention: RetentionSettings }>("/settings/retention", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  getWebUiSettings: () => apiFetch<WebUiSettings>("/settings/web-ui"),
  updateWebUiSettings: (payload: WebUiSettingsPayload) =>
    apiFetch<WebUiSettings>("/settings/web-ui", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  pruneRetention: () => apiFetch<Record<string, number>>("/settings/prune", { method: "POST" }),
  exportBackup: () => apiFetch<Record<string, unknown>>("/settings/export"),
  listAuditLogs: (params: { event_type?: string; limit?: number; offset?: number }) =>
    apiFetch<AuditLogsResponse>(`/audit-logs${buildQuery(params)}`),
};
