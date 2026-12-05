import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Key,
  Network,
  Save,
  Terminal,
  Trash2,
  UserPlus,
} from "lucide-react";
import { api } from "../api/client";
import type { RetentionSettings, UserRole } from "../api/types";
import { formatBytes, formatDateTime } from "../components/Badges";
import { useAuth } from "../hooks/useAuth";

type SettingsTab = "users" | "web-ui" | "oidc" | "retention" | "audit";

export function SettingsPage() {
  const { isAdmin, user: currentUser } = useAuth();
  const qc = useQueryClient();
  const [tab, setTab] = useState<SettingsTab>("users");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // User creation form
  const [newUsername, setNewUsername] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("viewer");

  // OIDC form state
  const [oidcEnabled, setOidcEnabled] = useState(false);
  const [oidcName, setOidcName] = useState("OIDC SSO");
  const [oidcIssuer, setOidcIssuer] = useState("");
  const [oidcClientId, setOidcClientId] = useState("");
  const [oidcSecret, setOidcSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [oidcScopes, setOidcScopes] = useState("openid profile email");
  const [groupsClaim, setGroupsClaim] = useState("groups");
  const [adminGroups, setAdminGroups] = useState("");
  const [viewerGroups, setViewerGroups] = useState("");
  const [autoProvision, setAutoProvision] = useState(true);
  const [disableLocal, setDisableLocal] = useState(false);
  const [discoveryInfo, setDiscoveryInfo] = useState<string | null>(null);

  // Retention form
  const [retDraft, setRetDraft] = useState<RetentionSettings>({
    raw_events_days: 14,
    rollup_1m_days: 7,
    rollup_1h_days: 365,
    audit_logs_days: 90,
    rule_dedup_window_seconds: 5,
  });

  // Web UI interface binding state
  const [webBindAll, setWebBindAll] = useState(true);
  const [webInterfaces, setWebInterfaces] = useState<string[]>([]);
  const [webAllowLoopback, setWebAllowLoopback] = useState(true);
  const [webSaving, setWebSaving] = useState(false);

  const usersQ = useQuery({
    queryKey: ["users"],
    queryFn: api.listUsers,
    enabled: isAdmin && tab === "users",
  });
  const sessionsQ = useQuery({
    queryKey: ["sessions"],
    queryFn: api.listSessions,
    enabled: tab === "users",
  });
  const webUiQ = useQuery({
    queryKey: ["web-ui-settings"],
    queryFn: api.getWebUiSettings,
    enabled: isAdmin && tab === "web-ui",
  });
  const interfacesQ = useQuery({
    queryKey: ["mdns-interfaces"],
    queryFn: api.listInterfaces,
    enabled: isAdmin && tab === "web-ui",
  });
  const oidcQ = useQuery({
    queryKey: ["oidc-settings"],
    queryFn: api.getOidcSettings,
    enabled: isAdmin && tab === "oidc",
  });
  const retentionQ = useQuery({
    queryKey: ["retention-settings"],
    queryFn: api.getRetention,
    enabled: isAdmin && tab === "retention",
  });
  const auditQ = useQuery({
    queryKey: ["audit-logs"],
    queryFn: () => api.listAuditLogs({ limit: 100 }),
    enabled: isAdmin && tab === "audit",
  });

  useEffect(() => {
    if (!oidcQ.data) return;
    setOidcEnabled(oidcQ.data.enabled);
    setOidcName(oidcQ.data.display_name);
    setOidcIssuer(oidcQ.data.issuer_url);
    setOidcClientId(oidcQ.data.client_id);
    setOidcScopes(oidcQ.data.scopes);
    setGroupsClaim(oidcQ.data.groups_claim);
    setAdminGroups(oidcQ.data.admin_groups.join(", "));
    setViewerGroups(oidcQ.data.viewer_groups.join(", "));
    setAutoProvision(oidcQ.data.auto_provision);
    setDisableLocal(oidcQ.data.disable_local_login);
  }, [oidcQ.data]);

  useEffect(() => {
    if (retentionQ.data?.retention) {
      setRetDraft(retentionQ.data.retention);
    }
  }, [retentionQ.data]);

  useEffect(() => {
    if (!webUiQ.data) return;
    setWebBindAll(webUiQ.data.bind_all);
    setWebInterfaces(webUiQ.data.interfaces);
    setWebAllowLoopback(webUiQ.data.allow_loopback);
  }, [webUiQ.data]);

  if (!isAdmin) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold">Settings</h1>
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-300">
          Administrator privileges are required to modify users, OIDC, or retention settings.
        </div>
      </div>
    );
  }

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await api.createUser({
        username: newUsername,
        password: newPassword,
        email: newEmail || undefined,
        role: newRole,
      });
      setNewUsername("");
      setNewEmail("");
      setNewPassword("");
      setNotice("User created.");
      void qc.invalidateQueries({ queryKey: ["users"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create user");
    }
  };

  const handleSaveOidc = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await api.updateOidcSettings({
        enabled: oidcEnabled,
        display_name: oidcName,
        issuer_url: oidcIssuer,
        client_id: oidcClientId,
        client_secret: oidcSecret || undefined,
        clear_client_secret: clearSecret,
        scopes: oidcScopes,
        groups_claim: groupsClaim,
        admin_groups: adminGroups
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        viewer_groups: viewerGroups
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        auto_provision: autoProvision,
        disable_local_login: disableLocal,
      });
      setOidcSecret("");
      setClearSecret(false);
      setNotice("OIDC settings saved.");
      void qc.invalidateQueries({ queryKey: ["oidc-settings"] });
      void qc.invalidateQueries({ queryKey: ["auth-status"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update OIDC settings");
    }
  };

  const handleTestDiscovery = async () => {
    setError(null);
    setDiscoveryInfo(null);
    try {
      const res = await api.testOidcDiscovery(oidcIssuer);
      setDiscoveryInfo(
        `OK — Issuer: ${res.issuer} | Auth: ${res.authorization_endpoint} | JWKS: ${res.jwks_uri}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Discovery test failed");
    }
  };

  const handleExportBackup = async () => {
    const data = await api.exportBackup();
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "avahi-ui-backup-redacted.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const toggleWebInterface = (ifaceName: string) => {
    setWebInterfaces((prev) =>
      prev.includes(ifaceName) ? prev.filter((item) => item !== ifaceName) : [...prev, ifaceName]
    );
  };

  const handleSaveWebUi = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setWebSaving(true);
    try {
      const res = await api.updateWebUiSettings({
        bind_all: webBindAll,
        interfaces: webBindAll ? [] : webInterfaces,
        allow_loopback: webBindAll ? true : webAllowLoopback,
      });
      if (res.rebind_scheduled) {
        setNotice("Web UI interface settings saved. Rebinding HTTP listeners now...");
        window.setTimeout(() => {
          void qc.invalidateQueries({ queryKey: ["web-ui-settings"] }).catch(() => {
            // Rebinding closes the active listening socket briefly
          });
        }, 1200);
      } else if (res.restart_required) {
        setNotice(
          "Web UI interface settings saved. Restart the avahi-ui service to apply the new interface bindings."
        );
        void qc.invalidateQueries({ queryKey: ["web-ui-settings"] });
      } else {
        setNotice("Web UI interface settings saved.");
        void qc.invalidateQueries({ queryKey: ["web-ui-settings"] });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save Web UI interface settings");
    } finally {
      setWebSaving(false);
    }
  };

  const detectedNonLoopback = (interfacesQ.data || []).filter(
    (i) => !i.is_loopback && i.name !== "lo"
  );
  const missingSelected = webInterfaces.filter(
    (name) => !detectedNonLoopback.some((iface) => iface.name === name)
  );
  const currentReqIface = webUiQ.data?.current_request_interface || null;
  const willDisconnectCurrent =
    !webBindAll &&
    currentReqIface !== null &&
    (currentReqIface === "lo" ? !webAllowLoopback : !webInterfaces.includes(currentReqIface));
  const hasValidWebSelection = webBindAll || webInterfaces.length > 0 || webAllowLoopback;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Settings & Administration</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Manage local users, Web UI network binding, OIDC single sign-on, retention, and audit logs
        </p>
      </div>

      <div className="flex gap-1.5 overflow-x-auto border-b border-slate-200 dark:border-slate-800 pb-2 -mx-1 px-1">
        {(
          [
            { id: "users", label: "Users & Sessions" },
            { id: "web-ui", label: "Web UI Access" },
            { id: "oidc", label: "OIDC SSO" },
            { id: "retention", label: "Retention & Backup" },
            { id: "audit", label: "Audit Log" },
          ] as Array<{ id: SettingsTab; label: string }>
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setTab(t.id);
              setError(null);
              setNotice(null);
            }}
            className={`whitespace-nowrap shrink-0 rounded-lg px-3 py-2 text-xs sm:text-sm font-medium ${
              tab === t.id
                ? "bg-sky-600 text-white"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-sm text-rose-500">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-500">
          {notice}
        </div>
      )}

      {/* TAB 1: USERS & SESSIONS */}
      {tab === "users" && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 min-w-0 space-y-6">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold">
                Users
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[560px] text-sm text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                    <tr>
                      <th className="px-4 py-2.5">Username</th>
                      <th className="px-4 py-2.5">Role</th>
                      <th className="px-4 py-2.5">Source</th>
                      <th className="px-4 py-2.5">Last Login</th>
                      <th className="px-4 py-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {(usersQ.data || []).map((u) => (
                      <tr key={u.id}>
                        <td className="px-4 py-2.5 font-medium">
                          {u.username}
                          {u.email && <div className="text-xs text-slate-400">{u.email}</div>}
                        </td>
                        <td className="px-4 py-2.5">
                          <select
                            disabled={u.id === currentUser?.id}
                            value={u.role}
                            onChange={async (e) => {
                              await api.updateUser(u.id, { role: e.target.value as UserRole });
                              void qc.invalidateQueries({ queryKey: ["users"] });
                            }}
                            className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs"
                          >
                            <option value="admin">admin</option>
                            <option value="viewer">viewer</option>
                          </select>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs whitespace-nowrap">{u.auth_source}</td>
                        <td className="px-4 py-2.5 text-xs text-slate-400 whitespace-nowrap">
                          {formatDateTime(u.last_login_at)}
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          {u.id !== currentUser?.id && (
                            <button
                              type="button"
                              onClick={async () => {
                                await api.deleteUser(u.id);
                                void qc.invalidateQueries({ queryKey: ["users"] });
                              }}
                              className="text-rose-500 hover:text-rose-400"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold">
                Active Sessions
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[480px] text-xs text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="px-4 py-2.5">User</th>
                      <th className="px-4 py-2.5">IP</th>
                      <th className="px-4 py-2.5">Created</th>
                      <th className="px-4 py-2.5 text-right">Revoke</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {(sessionsQ.data || []).map((s) => (
                      <tr key={s.id}>
                        <td className="px-4 py-2.5 font-medium whitespace-nowrap">
                          {s.username}{" "}
                          {s.is_current && (
                            <span className="ml-1 rounded bg-sky-500/15 text-sky-400 px-1.5 py-0.5 text-[10px]">
                              current
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono whitespace-nowrap">{s.ip_address || "—"}</td>
                        <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">{formatDateTime(s.created_at)}</td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          {!s.is_current && (
                            <button
                              type="button"
                              onClick={async () => {
                                await api.revokeSession(s.id);
                                void qc.invalidateQueries({ queryKey: ["sessions"] });
                              }}
                              className="text-rose-500 hover:underline"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <form
            onSubmit={(e) => void handleCreateUser(e)}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4 h-fit"
          >
            <h3 className="text-sm font-semibold flex items-center gap-1.5">
              <UserPlus className="h-4 w-4 text-sky-500" />
              Create Local User
            </h3>
            <div>
              <label className="block text-xs font-medium mb-1">Username</label>
              <input
                required
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Email</label>
              <input
                type="email"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Password (min 10 chars)</label>
              <input
                required
                minLength={10}
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Role</label>
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm"
              >
                <option value="viewer">Viewer (read-only)</option>
                <option value="admin">Admin (full access)</option>
              </select>
            </div>
            <button
              type="submit"
              className="w-full rounded-lg bg-sky-600 hover:bg-sky-500 text-white py-2 text-sm font-medium"
            >
              Create User
            </button>
          </form>
        </div>
      )}

      {/* TAB 2: WEB UI ACCESS */}
      {tab === "web-ui" && (
        <div className="max-w-3xl space-y-5">
          {/* Active Listener Status */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold flex items-center gap-2">
                <Network className="h-4 w-4 text-sky-500 shrink-0" />
                Active Web UI Listeners
              </h3>
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  webUiQ.data?.bind_all ?? true
                    ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                    : "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                }`}
              >
                {webUiQ.data?.bind_all ?? true ? "All Interfaces (*)" : "Restricted"}
              </span>
            </div>

            <div className="text-xs text-slate-500 dark:text-slate-400 space-y-1.5">
              <div>
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Listening sockets (port {webUiQ.data?.port ?? 8080}):
                </span>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {(webUiQ.data?.active_bindings || []).map((binding) => (
                    <code
                      key={binding}
                      className="rounded bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 px-2 py-0.5 font-mono text-[11px] break-all"
                    >
                      {binding}
                    </code>
                  ))}
                  {(webUiQ.data?.active_bindings || []).length === 0 && <span>Loading...</span>}
                </div>
              </div>

              {webUiQ.data?.current_request_ip && (
                <div>
                  Current browser connection:{" "}
                  <code className="font-mono text-sky-600 dark:text-sky-400 break-all">
                    {webUiQ.data.current_request_interface
                      ? `${webUiQ.data.current_request_interface} (${webUiQ.data.current_request_ip})`
                      : webUiQ.data.current_request_ip}
                  </code>
                </div>
              )}
            </div>

            {(webUiQ.data?.warnings || []).length > 0 && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200 space-y-1">
                {(webUiQ.data?.warnings || []).map((w, idx) => (
                  <div key={idx}>{w}</div>
                ))}
              </div>
            )}
          </div>

          {/* Interface Binding Configuration */}
          <form
            onSubmit={(e) => void handleSaveWebUi(e)}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-6 space-y-5"
          >
            <div>
              <h3 className="text-base font-semibold">
                Web UI & API Network Interface Binding
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Restrict which network interface(s) accept HTTP connections to Avahi-UI. Enforced at
                the Linux socket layer via <code className="font-mono">SO_BINDTODEVICE</code> so
                management access is not exposed on untrusted VLANs (such as IoT or Guest).
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setWebBindAll(true)}
                className={`text-left rounded-xl border p-3.5 transition-colors ${
                  webBindAll
                    ? "border-sky-500 bg-sky-500/10"
                    : "border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700"
                }`}
              >
                <div className="text-sm font-semibold">All Interfaces (*)</div>
                <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Accept Web UI connections on every interface in the container
                  {webUiQ.data?.env_host &&
                  !["", "0.0.0.0", "::"].includes(webUiQ.data.env_host)
                    ? ` (scoped by AVAHI_UI_HOST=${webUiQ.data.env_host})`
                    : "."}
                </div>
              </button>

              <button
                type="button"
                onClick={() => setWebBindAll(false)}
                className={`text-left rounded-xl border p-3.5 transition-colors ${
                  !webBindAll
                    ? "border-sky-500 bg-sky-500/10"
                    : "border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700"
                }`}
              >
                <div className="text-sm font-semibold">Specific Interface(s) Only</div>
                <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Bind HTTP sockets only to selected trusted management/LAN interface(s).
                </div>
              </button>
            </div>

            {!webBindAll && (
              <div className="space-y-4">
                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Select Allowed Interface(s)
                  </div>

                  {detectedNonLoopback.length === 0 ? (
                    <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 p-3 text-xs text-slate-400">
                      No non-loopback network interfaces detected.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {detectedNonLoopback.map((iface) => {
                        const checked = webInterfaces.includes(iface.name);
                        const isCurrent = iface.name === currentReqIface;
                        const ips = [...iface.ipv4_addresses, ...iface.ipv6_addresses].join(", ");
                        return (
                          <label
                            key={iface.name}
                            className={`flex flex-wrap items-start justify-between gap-2 rounded-lg border p-3 cursor-pointer transition-colors ${
                              checked
                                ? "border-sky-500/70 bg-sky-500/5"
                                : "border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700"
                            }`}
                          >
                            <div className="flex items-start gap-2.5 min-w-0 flex-1">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleWebInterface(iface.name)}
                                className="mt-0.5 shrink-0"
                              />
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs font-semibold">
                                  <span>{iface.name}</span>
                                  {iface.vlan_id != null && (
                                    <span className="rounded bg-sky-500/15 text-sky-500 px-1.5 py-0.5 text-[10px]">
                                      VLAN {iface.vlan_id}
                                    </span>
                                  )}
                                  {isCurrent && (
                                    <span className="rounded bg-emerald-500/15 text-emerald-500 px-1.5 py-0.5 text-[10px] font-sans font-medium">
                                      Current connection
                                    </span>
                                  )}
                                </div>
                                <div className="font-mono text-[11px] text-slate-400 break-all mt-0.5">
                                  {ips || "No IP address assigned"}
                                </div>
                              </div>
                            </div>
                            <span
                              className={`shrink-0 font-mono text-[11px] ${
                                iface.operstate.toUpperCase() === "UP"
                                  ? "text-emerald-500"
                                  : "text-slate-400"
                              }`}
                            >
                              {iface.operstate}
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  )}

                  {missingSelected.map((missing) => (
                    <label
                      key={`missing-${missing}`}
                      className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 cursor-pointer"
                    >
                      <div className="flex items-center gap-2.5">
                        <input
                          type="checkbox"
                          checked={true}
                          onChange={() => toggleWebInterface(missing)}
                        />
                        <span className="font-mono text-xs font-semibold">{missing}</span>
                        <span className="text-xs text-amber-500">(not currently detected)</span>
                      </div>
                    </label>
                  ))}
                </div>

                <label className="flex items-start gap-2.5 text-sm cursor-pointer rounded-lg border border-slate-200 dark:border-slate-800 p-3">
                  <input
                    type="checkbox"
                    checked={webAllowLoopback}
                    onChange={(e) => setWebAllowLoopback(e.target.checked)}
                    className="mt-1 shrink-0"
                  />
                  <div className="text-xs space-y-0.5">
                    <div className="font-medium text-slate-800 dark:text-slate-200">
                      Also allow localhost / loopback (lo — 127.0.0.1 &amp; ::1)
                    </div>
                    <div className="text-slate-500 dark:text-slate-400">
                      Keeps local health checks, <code className="font-mono">curl</code>, and local
                      reverse proxies working without exposing the Web UI on other VLANs.
                    </div>
                  </div>
                </label>

                {!hasValidWebSelection && (
                  <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
                    Select at least one interface, enable loopback, or switch to All Interfaces.
                  </div>
                )}

                {willDisconnectCurrent && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2">
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-500" />
                    <div className="space-y-1 min-w-0">
                      <div className="font-semibold">
                        Lockout Warning: You are currently connected via{" "}
                        <span className="font-mono">{currentReqIface}</span>
                      </div>
                      <p>
                        Saving this setting will stop listening on{" "}
                        <span className="font-mono">{currentReqIface}</span> and immediately drop
                        your current browser session. To recover from the LXC console, run{" "}
                        <code className="font-mono break-all">
                          avahi-ui-ctl reset-web-interface &amp;&amp; systemctl restart avahi-ui
                        </code>
                        .
                      </p>
                    </div>
                  </div>
                )}
              </div>
            )}

            <button
              type="submit"
              disabled={webSaving || !hasValidWebSelection}
              className="w-full sm:w-auto justify-center inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-2 text-sm font-medium disabled:opacity-50"
            >
              <Save className="h-4 w-4" />
              {webSaving ? "Applying..." : "Save & Apply Interface Binding"}
            </button>
          </form>

          {/* CLI Recovery Note */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-2 text-xs text-slate-500 dark:text-slate-400">
            <div className="font-semibold text-slate-700 dark:text-slate-200 flex items-center gap-1.5">
              <Terminal className="h-3.5 w-3.5 text-sky-500" />
              Console Recovery Command
            </div>
            <p>
              If you ever lock yourself out of the Web UI, restore access to all interfaces inside
              your Proxmox LXC shell:
            </p>
            <code className="block rounded bg-slate-100 dark:bg-slate-950 px-3 py-2 font-mono text-[11px] text-slate-800 dark:text-slate-200 overflow-x-auto break-all">
              avahi-ui-ctl reset-web-interface &amp;&amp; systemctl restart avahi-ui
            </code>
          </div>
        </div>
      )}

      {/* TAB 3: OIDC SSO */}
      {tab === "oidc" && (
        <form
          onSubmit={(e) => void handleSaveOidc(e)}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-6 space-y-5 max-w-3xl"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold flex items-center gap-2">
                <Key className="h-4 w-4 text-sky-500" />
                OpenID Connect (OIDC) Provider
              </h3>
              <p className="text-xs text-slate-400">
                Supports Authorization Code + PKCE (S256) with Authentik, Keycloak, Authelia, Pocket ID, etc.
              </p>
            </div>
            <label className="inline-flex items-center gap-2 text-sm font-medium shrink-0">
              <input
                type="checkbox"
                checked={oidcEnabled}
                onChange={(e) => setOidcEnabled(e.target.checked)}
              />
              Enable OIDC
            </label>
          </div>

          {oidcQ.data?.redirect_uri_hint && (
            <div className="rounded-lg bg-slate-100 dark:bg-slate-950 p-3 text-xs">
              <span className="text-slate-400">Redirect URI (configure in your IdP): </span>
              <code className="font-mono text-sky-500 break-all">{oidcQ.data.redirect_uri_hint}</code>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium mb-1">Button Display Name</label>
              <input
                value={oidcName}
                onChange={(e) => setOidcName(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Client ID</label>
              <input
                value={oidcClientId}
                onChange={(e) => setOidcClientId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium mb-1">Issuer URL (HTTPS)</label>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                value={oidcIssuer}
                onChange={(e) => setOidcIssuer(e.target.value)}
                placeholder="https://auth.example.internal/application/o/avahi-ui/"
                className="flex-1 min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
              <button
                type="button"
                onClick={() => void handleTestDiscovery()}
                className="shrink-0 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium"
              >
                Test Discovery
              </button>
            </div>
            {discoveryInfo && (
              <div className="mt-1.5 text-xs text-emerald-500 flex items-start gap-1.5 break-all">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                <span>{discoveryInfo}</span>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium mb-1">
                Client Secret (write-only, encrypted at rest)
                {oidcQ.data?.has_client_secret && (
                  <span className="ml-2 rounded bg-emerald-500/15 text-emerald-500 px-1.5 py-0.5 text-[10px]">
                    Secret stored
                  </span>
                )}
              </label>
              <input
                type="password"
                value={oidcSecret}
                onChange={(e) => setOidcSecret(e.target.value)}
                placeholder={
                  oidcQ.data?.has_client_secret ? "Leave blank to keep existing" : "Optional for PKCE public clients"
                }
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
              {oidcQ.data?.has_client_secret && (
                <label className="mt-1 inline-flex items-center gap-1.5 text-xs text-slate-400">
                  <input
                    type="checkbox"
                    checked={clearSecret}
                    onChange={(e) => setClearSecret(e.target.checked)}
                  />
                  Clear stored secret
                </label>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">Scopes</label>
              <input
                value={oidcScopes}
                onChange={(e) => setOidcScopes(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium mb-1">Groups Claim</label>
              <input
                value={groupsClaim}
                onChange={(e) => setGroupsClaim(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Admin Groups (comma-sep)</label>
              <input
                value={adminGroups}
                onChange={(e) => setAdminGroups(e.target.value)}
                placeholder="avahi-admins"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Viewer Groups (comma-sep)</label>
              <input
                value={viewerGroups}
                onChange={(e) => setViewerGroups(e.target.value)}
                placeholder="avahi-viewers"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
            </div>
          </div>

          <div className="space-y-2 text-sm">
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                checked={autoProvision}
                onChange={(e) => setAutoProvision(e.target.checked)}
                className="mt-1 shrink-0"
              />
              <span className="break-words">Auto-provision OIDC users on first login</span>
            </label>
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                checked={disableLocal}
                onChange={(e) => setDisableLocal(e.target.checked)}
                className="mt-1 shrink-0"
              />
              <span className="break-words">
                Disable local password login (requires verified OIDC admin login; recoverable via{" "}
                <code className="font-mono text-xs break-all">avahi-ui-ctl enable-local-auth</code>)
              </span>
            </label>
          </div>

          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-2 text-sm font-medium"
          >
            <Save className="h-4 w-4" />
            Save OIDC Settings
          </button>
        </form>
      )}

      {/* TAB 3: RETENTION & BACKUP */}
      {tab === "retention" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4">
            <h3 className="text-sm font-semibold">History & Rollup Retention</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block font-medium mb-1">Raw Events & Rule History (days)</label>
                <input
                  type="number"
                  value={retDraft.raw_events_days}
                  onChange={(e) =>
                    setRetDraft({ ...retDraft, raw_events_days: Number(e.target.value) })
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">1-Minute Rollups (days)</label>
                <input
                  type="number"
                  value={retDraft.rollup_1m_days}
                  onChange={(e) =>
                    setRetDraft({ ...retDraft, rollup_1m_days: Number(e.target.value) })
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">1-Hour Rollups (days)</label>
                <input
                  type="number"
                  value={retDraft.rollup_1h_days}
                  onChange={(e) =>
                    setRetDraft({ ...retDraft, rollup_1h_days: Number(e.target.value) })
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">Audit Logs (days)</label>
                <input
                  type="number"
                  value={retDraft.audit_logs_days}
                  onChange={(e) =>
                    setRetDraft({ ...retDraft, audit_logs_days: Number(e.target.value) })
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block font-medium mb-1">
                  Rule History Burst Coalescing Window (seconds)
                </label>
                <input
                  type="number"
                  value={retDraft.rule_dedup_window_seconds}
                  onChange={(e) =>
                    setRetDraft({
                      ...retDraft,
                      rule_dedup_window_seconds: Number(e.target.value),
                    })
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5"
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={async () => {
                  await api.updateRetention(retDraft);
                  setNotice("Retention settings updated.");
                }}
                className="rounded-lg bg-sky-600 text-white px-4 py-2 text-xs font-medium"
              >
                Save Retention
              </button>
              <button
                type="button"
                onClick={async () => {
                  const res = await api.pruneRetention();
                  setNotice(`Pruned database: ${JSON.stringify(res)}`);
                  void qc.invalidateQueries({ queryKey: ["retention-settings"] });
                }}
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium"
              >
                Prune Expired Data Now
              </button>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4">
            <h3 className="text-sm font-semibold">Database & Redacted Export</h3>
            <div className="space-y-1.5 text-xs">
              <div>
                SQLite WAL Size:{" "}
                <strong className="font-mono">
                  {formatBytes(retentionQ.data?.stats.db_size_bytes ?? 0)}
                </strong>
              </div>
              <div>mDNS Events: {retentionQ.data?.stats.mdns_events_count ?? 0}</div>
              <div>Rule History Rows: {retentionQ.data?.stats.rule_history_count ?? 0}</div>
              <div>Metrics Rollup Buckets: {retentionQ.data?.stats.rollup_count ?? 0}</div>
              <div>Audit Log Entries: {retentionQ.data?.stats.audit_logs_count ?? 0}</div>
            </div>
            <button
              type="button"
              onClick={() => void handleExportBackup()}
              className="w-full sm:w-auto justify-center inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium"
            >
              <Download className="h-3.5 w-3.5 shrink-0" />
              Export Redacted Configuration Backup (JSON)
            </button>
          </div>
        </div>
      )}

      {/* TAB 4: AUDIT LOG */}
      {tab === "audit" && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full min-w-[760px] text-xs text-left">
            <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Event</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">IP</th>
                <th className="px-4 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {(auditQ.data?.items || []).map((entry) => (
                <tr key={entry.id}>
                  <td className="px-4 py-2.5 text-slate-500 whitespace-nowrap">
                    {formatDateTime(entry.timestamp)}
                  </td>
                  <td className="px-4 py-2.5 font-medium whitespace-nowrap">{entry.actor_username}</td>
                  <td className="px-4 py-2.5 font-mono whitespace-nowrap">{entry.event_type}</td>
                  <td className="px-4 py-2.5 font-mono">{entry.target}</td>
                  <td className="px-4 py-2.5 font-mono whitespace-nowrap">{entry.ip_address || "—"}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-400 max-w-[260px] sm:max-w-md break-all">
                    {JSON.stringify(entry.details)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
