import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, Key, Save, Trash2, UserPlus } from "lucide-react";
import { api } from "../api/client";
import type { RetentionSettings, UserRole } from "../api/types";
import { formatBytes, formatDateTime } from "../components/Badges";
import { useAuth } from "../hooks/useAuth";

type SettingsTab = "users" | "oidc" | "retention" | "audit";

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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Settings & Administration</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Manage local users, OIDC single sign-on, history retention, and audit logs
        </p>
      </div>

      <div className="flex gap-1.5 overflow-x-auto border-b border-slate-200 dark:border-slate-800 pb-2 -mx-1 px-1">
        {(
          [
            { id: "users", label: "Users & Sessions" },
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

      {/* TAB 2: OIDC SSO */}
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
