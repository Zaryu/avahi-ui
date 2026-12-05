import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Download,
  FileCode2,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldPlus,
  Square,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import type { StaticHost } from "../api/types";
import { formatBytes, formatDateTime } from "../components/Badges";
import { RepeaterManager } from "../components/RepeaterManager";
import { useAuth } from "../hooks/useAuth";

type MdnsTab = "live" | "history" | "repeaters" | "static-services" | "static-hosts" | "daemon";

export function MdnsPage() {
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [tab, setTab] = useState<MdnsTab>("live");

  // Live services filters
  const [liveQ, setLiveQ] = useState("");
  const [liveIface, setLiveIface] = useState("");
  const [liveStatus, setLiveStatus] = useState("active");

  // History filters
  const [histQ, setHistQ] = useState("");
  const [histType, setHistType] = useState("all");
  const [histOffset, setHistOffset] = useState(0);

  // Config editor state
  const [confSections, setConfSections] = useState<Record<string, Record<string, string>>>({});
  const [diffPreview, setDiffPreview] = useState<string | null>(null);
  const [confNotice, setConfNotice] = useState<string | null>(null);
  const [confError, setConfError] = useState<string | null>(null);

  // Static service modal/editor state
  const [svcSlug, setSvcSlug] = useState("");
  const [svcName, setSvcName] = useState("");
  const [svcType, setSvcType] = useState("_http._tcp");
  const [svcPort, setSvcPort] = useState(80);
  const [svcTxt, setSvcTxt] = useState("");
  const [svcEnabled, setSvcEnabled] = useState(true);
  const [svcRawMode, setSvcRawMode] = useState(false);
  const [svcRawXml, setSvcRawXml] = useState("");
  const [svcEditing, setSvcEditing] = useState(false);

  // Hosts state
  const [hostsDraft, setHostsDraft] = useState<StaticHost[]>([]);

  const statusQ = useQuery({ queryKey: ["mdns-status"], queryFn: api.getMdnsStatus });
  const interfacesQ = useQuery({ queryKey: ["mdns-interfaces"], queryFn: api.listInterfaces });
  const logsQ = useQuery({
    queryKey: ["mdns-logs"],
    queryFn: () => api.getAvahiLogs(120),
    enabled: tab === "daemon",
  });
  const configQ = useQuery({
    queryKey: ["mdns-config"],
    queryFn: api.getAvahiConfig,
    enabled: tab === "daemon",
  });
  const backupsQ = useQuery({
    queryKey: ["mdns-backups"],
    queryFn: api.listConfigBackups,
    enabled: tab === "daemon",
  });

  useEffect(() => {
    if (configQ.data?.sections) {
      setConfSections(JSON.parse(JSON.stringify(configQ.data.sections)));
    }
  }, [configQ.data]);

  const liveQry = useQuery({
    queryKey: ["mdns-live", liveStatus, liveIface, liveQ],
    queryFn: () =>
      api.listLiveServices({
        status: liveStatus,
        interface: liveIface || undefined,
        q: liveQ || undefined,
      }),
    enabled: tab === "live",
    refetchInterval: 10000,
  });

  const histQry = useQuery({
    queryKey: ["mdns-history", histType, histQ, histOffset],
    queryFn: () =>
      api.listMdnsHistory({
        event_type: histType,
        q: histQ || undefined,
        limit: 50,
        offset: histOffset,
      }),
    enabled: tab === "history",
  });

  const staticSvcQ = useQuery({
    queryKey: ["static-services"],
    queryFn: api.listStaticServices,
    enabled: tab === "static-services",
  });
  const presetsQ = useQuery({
    queryKey: ["static-service-presets"],
    queryFn: api.getStaticServicePresets,
    enabled: tab === "static-services",
  });

  const hostsQ = useQuery({
    queryKey: ["static-hosts"],
    queryFn: api.listStaticHosts,
    enabled: tab === "static-hosts",
  });

  useEffect(() => {
    if (hostsQ.data) {
      setHostsDraft(hostsQ.data);
    }
  }, [hostsQ.data]);

  const serviceCtrlMut = useMutation({
    mutationFn: (action: "start" | "stop" | "restart" | "reload") =>
      api.controlAvahiService(action),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["mdns-status"] });
      void qc.invalidateQueries({ queryKey: ["mdns-logs"] });
    },
  });

  const setConfField = (section: string, key: string, value: string) => {
    setConfSections((prev) => ({
      ...prev,
      [section]: {
        ...(prev[section] || {}),
        [key]: value,
      },
    }));
  };

  const handlePreviewDiff = async () => {
    setConfError(null);
    try {
      const res = await api.diffAvahiConfig(confSections);
      setDiffPreview(res.diff || "No changes detected.");
    } catch (err) {
      setConfError(err instanceof Error ? err.message : "Failed to diff config");
    }
  };

  const handleSaveConfig = async () => {
    setConfError(null);
    setConfNotice(null);
    try {
      const res = await api.updateAvahiConfig(confSections, true);
      setDiffPreview(null);
      setConfNotice(`Saved & reloaded Avahi (backup: ${res.backup_id})`);
      void qc.invalidateQueries({ queryKey: ["mdns-config"] });
      void qc.invalidateQueries({ queryKey: ["mdns-backups"] });
      void qc.invalidateQueries({ queryKey: ["mdns-status"] });
    } catch (err) {
      setConfError(err instanceof Error ? err.message : "Failed to save config");
    }
  };

  const handleRollback = async (backupId: string) => {
    setConfError(null);
    setConfNotice(null);
    try {
      await api.rollbackConfig(backupId);
      setConfNotice(`Rolled back to ${backupId}`);
      void qc.invalidateQueries({ queryKey: ["mdns-config"] });
      void qc.invalidateQueries({ queryKey: ["mdns-backups"] });
    } catch (err) {
      setConfError(err instanceof Error ? err.message : "Rollback failed");
    }
  };

  const handleSaveStaticSvc = async (e: React.FormEvent) => {
    e.preventDefault();
    setConfError(null);
    try {
      await api.saveStaticService(
        svcRawMode
          ? { slug: svcSlug, enabled: svcEnabled, raw_xml: svcRawXml }
          : {
              slug: svcSlug,
              enabled: svcEnabled,
              name: svcName,
              services: [
                {
                  type: svcType,
                  port: Number(svcPort),
                  txt_records: svcTxt
                    .split("\n")
                    .map((l) => l.trim())
                    .filter(Boolean),
                },
              ],
            },
        svcEditing
      );
      setSvcSlug("");
      setSvcName("");
      setSvcTxt("");
      setSvcRawXml("");
      setSvcEditing(false);
      void qc.invalidateQueries({ queryKey: ["static-services"] });
    } catch (err) {
      setConfError(err instanceof Error ? err.message : "Failed to save static service");
    }
  };

  const handleSaveHosts = async () => {
    setConfError(null);
    setConfNotice(null);
    try {
      await api.saveStaticHosts(hostsDraft);
      setConfNotice("Saved /etc/avahi/hosts");
      void qc.invalidateQueries({ queryKey: ["static-hosts"] });
    } catch (err) {
      setConfError(err instanceof Error ? err.message : "Failed to save static hosts");
    }
  };

  const tabs: Array<{ id: MdnsTab; label: string }> = [
    { id: "live", label: "Live Services" },
    { id: "history", label: "mDNS History" },
    { id: "repeaters", label: "Interface Repeaters" },
    { id: "static-services", label: "Static Services" },
    { id: "static-hosts", label: "Static Hosts" },
    { id: "daemon", label: "Daemon & Config" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">mDNS & Avahi Management</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Browse discovered services, inspect mDNS history, and configure avahi-daemon
          </p>
        </div>
        <div className="text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2">
          D-Bus: <span className="font-medium">{statusQ.data?.dbus_browser.status || "—"}</span>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1.5 overflow-x-auto border-b border-slate-200 dark:border-slate-800 pb-2 -mx-1 px-1">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setTab(t.id);
              setConfError(null);
              setConfNotice(null);
            }}
            className={`whitespace-nowrap shrink-0 rounded-lg px-3 py-2 text-xs sm:text-sm font-medium transition-colors ${
              tab === t.id
                ? "bg-sky-600 text-white"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {confError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-sm text-rose-600 dark:text-rose-300">
          {confError}
        </div>
      )}
      {confNotice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
          {confNotice}
        </div>
      )}

      {/* TAB 1: LIVE SERVICES */}
      {tab === "live" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <input
              value={liveQ}
              onChange={(e) => setLiveQ(e.target.value)}
              placeholder="Search instance, service type, hostname, IP..."
              className="sm:col-span-2 w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
            />
            <select
              value={liveIface}
              onChange={(e) => setLiveIface(e.target.value)}
              className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
            >
              <option value="">All Interfaces</option>
              {(interfacesQ.data || []).map((i) => (
                <option key={i.name} value={i.name}>
                  {i.name}
                </option>
              ))}
            </select>
            <select
              value={liveStatus}
              onChange={(e) => setLiveStatus(e.target.value)}
              className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
            >
              <option value="active">Active</option>
              <option value="all">All Statuses</option>
              <option value="removed">Removed</option>
            </select>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full min-w-[740px] text-sm text-left">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Instance</th>
                  <th className="px-4 py-3">Service Type</th>
                  <th className="px-4 py-3">Host / Address</th>
                  <th className="px-4 py-3">Port</th>
                  <th className="px-4 py-3">Interface</th>
                  <th className="px-4 py-3">Last Seen</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {(liveQry.data || []).length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                      No discovered mDNS services match your filter.
                    </td>
                  </tr>
                ) : (
                  (liveQry.data || []).map((svc) => (
                    <tr key={svc.id}>
                      <td className="px-4 py-3 font-medium">
                        {svc.instance_name}
                        {Array.isArray(svc.txt_records) && svc.txt_records.length > 0 && (
                          <div className="text-[11px] font-mono text-slate-400 truncate max-w-xs">
                            {svc.txt_records.join(" · ")}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">{svc.service_type}</td>
                      <td className="px-4 py-3 font-mono text-xs">
                        <div>{svc.hostname || "—"}</div>
                        <div className="text-slate-400">{svc.ipv4 || svc.ipv6 || ""}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">{svc.port ?? "—"}</td>
                      <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">{svc.interface}</td>
                      <td className="px-4 py-3 text-xs text-slate-500 whitespace-nowrap">
                        {formatDateTime(svc.last_seen_at)}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        {isAdmin && (
                          <button
                            type="button"
                            onClick={() =>
                              navigate("/rules", {
                                state: {
                                  prefillRule: {
                                    name: `Allow ${svc.service_type} from ${svc.interface}`,
                                    action: "allow",
                                    source_interfaces: [svc.interface],
                                    service_types: [svc.service_type],
                                  },
                                },
                              })
                            }
                            className="inline-flex items-center gap-1 rounded-md border border-sky-500/40 px-2.5 py-1 text-xs font-medium text-sky-600 dark:text-sky-400 hover:bg-sky-500/10"
                          >
                            <ShieldPlus className="h-3.5 w-3.5" />
                            Create Rule
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: MDNS HISTORY */}
      {tab === "history" && (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 flex-1 min-w-0">
              <input
                value={histQ}
                onChange={(e) => {
                  setHistQ(e.target.value);
                  setHistOffset(0);
                }}
                placeholder="Search service, instance, hostname, IP..."
                className="sm:col-span-2 w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
              <select
                value={histType}
                onChange={(e) => {
                  setHistType(e.target.value);
                  setHistOffset(0);
                }}
                className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              >
                <option value="all">All Event Types</option>
                <option value="DISCOVERED">DISCOVERED</option>
                <option value="UPDATED">UPDATED</option>
                <option value="REMOVED">REMOVED</option>
                <option value="QUERY">QUERY</option>
                <option value="RESPONSE">RESPONSE</option>
              </select>
            </div>
            <a
              href={`/api/v1/mdns/history?format=csv&event_type=${encodeURIComponent(histType)}&q=${encodeURIComponent(histQ)}`}
              className="w-full sm:w-auto justify-center shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </a>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full min-w-[680px] text-sm text-left">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Event</th>
                  <th className="px-4 py-3">Interface</th>
                  <th className="px-4 py-3">Source IP</th>
                  <th className="px-4 py-3">Service Type</th>
                  <th className="px-4 py-3">Instance / Host</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {(histQry.data?.items || []).map((ev) => (
                  <tr key={ev.id}>
                    <td className="px-4 py-2.5 text-xs text-slate-500 whitespace-nowrap">
                      {formatDateTime(ev.timestamp)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs whitespace-nowrap">{ev.event_type}</td>
                    <td className="px-4 py-2.5 font-mono text-xs whitespace-nowrap">{ev.interface}</td>
                    <td className="px-4 py-2.5 font-mono text-xs whitespace-nowrap">{ev.src_ip || "—"}</td>
                    <td className="px-4 py-2.5 font-mono text-xs">{ev.service_type || "—"}</td>
                    <td className="px-4 py-2.5 text-xs">
                      {ev.instance_name || ev.hostname || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span>Total events: {histQry.data?.total ?? 0}</span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={histOffset === 0}
                onClick={() => setHistOffset(Math.max(0, histOffset - 50))}
                className="rounded border border-slate-300 dark:border-slate-700 px-3 py-1 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={histOffset + 50 >= (histQry.data?.total ?? 0)}
                onClick={() => setHistOffset(histOffset + 50)}
                className="rounded border border-slate-300 dark:border-slate-700 px-3 py-1 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2B: INTERFACE REPEATERS */}
      {tab === "repeaters" && <RepeaterManager interfaces={interfacesQ.data || []} />}

      {/* TAB 3: STATIC SERVICES */}
      {tab === "static-services" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold">
              Published Static Services (/etc/avahi/services/*.service)
            </h3>
            {(staticSvcQ.data || []).length === 0 ? (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-sm text-slate-400">
                No static Avahi service XML files configured.
              </div>
            ) : (
              (staticSvcQ.data || []).map((svc) => (
                <div
                  key={svc.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="font-semibold text-sm">{svc.name}</div>
                      <div className="font-mono text-xs text-slate-400 break-all">{svc.filename}</div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span
                        className={`rounded-full px-2 py-0.5 text-xs ${
                          svc.enabled
                            ? "bg-emerald-500/15 text-emerald-500"
                            : "bg-slate-500/15 text-slate-400"
                        }`}
                      >
                        {svc.enabled ? "Enabled" : "Disabled"}
                      </span>
                      {isAdmin && (
                        <>
                          <button
                            type="button"
                            onClick={() => {
                              setSvcSlug(svc.id);
                              setSvcName(svc.name);
                              setSvcEnabled(svc.enabled);
                              setSvcRawXml(svc.raw_xml);
                              setSvcType(svc.services[0]?.type || "_http._tcp");
                              setSvcPort(svc.services[0]?.port || 80);
                              setSvcTxt((svc.services[0]?.txt_records || []).join("\n"));
                              setSvcEditing(true);
                            }}
                            className="text-xs text-sky-500 hover:underline"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await api.deleteStaticService(svc.id);
                              void qc.invalidateQueries({ queryKey: ["static-services"] });
                            }}
                            className="text-rose-500 hover:text-rose-400"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-xs font-mono">
                    {svc.services.map((entry, idx) => (
                      <span
                        key={idx}
                        className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5"
                      >
                        {entry.type}:{entry.port}
                      </span>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>

          {isAdmin && (
            <form
              onSubmit={(e) => void handleSaveStaticSvc(e)}
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4 h-fit"
            >
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">
                  {svcEditing ? `Edit ${svcSlug}.service` : "Add Static Service"}
                </h3>
                <button
                  type="button"
                  onClick={() => setSvcRawMode(!svcRawMode)}
                  className="inline-flex items-center gap-1 text-xs text-sky-500"
                >
                  <FileCode2 className="h-3.5 w-3.5" />
                  {svcRawMode ? "Guided Form" : "Raw XML"}
                </button>
              </div>

              {!svcEditing && (presetsQ.data || []).length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {(presetsQ.data || []).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => {
                        setSvcSlug(p.id);
                        setSvcName(p.name);
                        setSvcType(p.services[0]?.type || "_http._tcp");
                        setSvcPort(p.services[0]?.port || 80);
                        setSvcTxt((p.services[0]?.txt_records || []).join("\n"));
                        setSvcRawMode(false);
                      }}
                      className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-1 text-xs hover:bg-sky-500/20"
                    >
                      Preset: {p.label}
                    </button>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium mb-1">Filename Slug</label>
                  <input
                    required
                    disabled={svcEditing}
                    value={svcSlug}
                    onChange={(e) => setSvcSlug(e.target.value)}
                    placeholder="office-printer"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono"
                  />
                </div>
                <div className="flex items-end pb-1.5">
                  <label className="inline-flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={svcEnabled}
                      onChange={(e) => setSvcEnabled(e.target.checked)}
                    />
                    Enabled (.service)
                  </label>
                </div>
              </div>

              {svcRawMode ? (
                <div>
                  <label className="block text-xs font-medium mb-1">Raw XML</label>
                  <textarea
                    required
                    rows={10}
                    value={svcRawXml}
                    onChange={(e) => setSvcRawXml(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-3 text-xs font-mono"
                  />
                </div>
              ) : (
                <>
                  <div>
                    <label className="block text-xs font-medium mb-1">Service Display Name</label>
                    <input
                      required
                      value={svcName}
                      onChange={(e) => setSvcName(e.target.value)}
                      placeholder="Printer on %h"
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm"
                    />
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium mb-1">Service Type</label>
                      <input
                        required
                        value={svcType}
                        onChange={(e) => setSvcType(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">Port</label>
                      <input
                        required
                        type="number"
                        min={0}
                        max={65535}
                        value={svcPort}
                        onChange={(e) => setSvcPort(Number(e.target.value))}
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">TXT Records (one per line)</label>
                    <textarea
                      rows={3}
                      value={svcTxt}
                      onChange={(e) => setSvcTxt(e.target.value)}
                      placeholder="path=/"
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2.5 text-xs font-mono"
                    />
                  </div>
                </>
              )}

              <div className="flex gap-2 justify-end">
                {svcEditing && (
                  <button
                    type="button"
                    onClick={() => {
                      setSvcEditing(false);
                      setSvcSlug("");
                      setSvcName("");
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-sm"
                  >
                    Cancel
                  </button>
                )}
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-1.5 text-sm font-medium"
                >
                  <Save className="h-4 w-4" />
                  Save Service
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* TAB 4: STATIC HOSTS */}
      {tab === "static-hosts" && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold">Static Hosts (/etc/avahi/hosts)</h3>
              <p className="text-xs text-slate-400">
                Publish static .local hostname mappings across mDNS
              </p>
            </div>
            {isAdmin && (
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setHostsDraft([...hostsDraft, { ip: "192.168.1.10", hostname: "host.local" }])
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Row
                </button>
                <button
                  type="button"
                  onClick={() => void handleSaveHosts()}
                  className="inline-flex items-center gap-1 rounded-lg bg-sky-600 text-white px-3 py-1.5 text-xs font-medium"
                >
                  <Save className="h-3.5 w-3.5" />
                  Save Hosts
                </button>
              </div>
            )}
          </div>

          <div className="space-y-2">
            {hostsDraft.length === 0 ? (
              <div className="text-sm text-slate-400 py-4">No static host entries configured.</div>
            ) : (
              hostsDraft.map((h, idx) => (
                <div
                  key={idx}
                  className="flex flex-col sm:grid sm:grid-cols-12 gap-2 sm:gap-3 sm:items-center rounded-lg sm:rounded-none border border-slate-200/70 dark:border-slate-800/70 sm:border-0 p-2.5 sm:p-0"
                >
                  <input
                    disabled={!isAdmin}
                    value={h.ip}
                    onChange={(e) => {
                      const next = [...hostsDraft];
                      next[idx] = { ...next[idx], ip: e.target.value };
                      setHostsDraft(next);
                    }}
                    placeholder="192.168.20.50"
                    className="w-full sm:col-span-5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono"
                  />
                  <input
                    disabled={!isAdmin}
                    value={h.hostname}
                    onChange={(e) => {
                      const next = [...hostsDraft];
                      next[idx] = { ...next[idx], hostname: e.target.value };
                      setHostsDraft(next);
                    }}
                    placeholder="printer.local"
                    className="w-full sm:col-span-6 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono"
                  />
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => setHostsDraft(hostsDraft.filter((_, i) => i !== idx))}
                      className="self-end sm:self-auto sm:col-span-1 text-rose-500 hover:text-rose-400 inline-flex items-center gap-1 sm:justify-center text-xs"
                    >
                      <Trash2 className="h-4 w-4" />
                      <span className="sm:hidden">Remove</span>
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 5: DAEMON & CONFIG */}
      {tab === "daemon" && (
        <div className="space-y-6">
          {/* Service Controls & Interfaces */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold">avahi-daemon Service Control</h3>
                  <p className="text-xs text-slate-400">
                    State: {statusQ.data?.daemon.active_state} ({statusQ.data?.daemon.sub_state}) · PID{" "}
                    {statusQ.data?.daemon.main_pid ?? "—"}
                  </p>
                </div>
                {isAdmin && (
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => serviceCtrlMut.mutate("start")}
                      className="inline-flex items-center gap-1 rounded bg-emerald-600 text-white px-2.5 py-1 text-xs"
                    >
                      <Play className="h-3 w-3" /> Start
                    </button>
                    <button
                      type="button"
                      onClick={() => serviceCtrlMut.mutate("reload")}
                      className="inline-flex items-center gap-1 rounded bg-sky-600 text-white px-2.5 py-1 text-xs"
                    >
                      <RefreshCw className="h-3 w-3" /> Reload
                    </button>
                    <button
                      type="button"
                      onClick={() => serviceCtrlMut.mutate("restart")}
                      className="inline-flex items-center gap-1 rounded bg-amber-600 text-white px-2.5 py-1 text-xs"
                    >
                      Restart
                    </button>
                    <button
                      type="button"
                      onClick={() => serviceCtrlMut.mutate("stop")}
                      className="inline-flex items-center gap-1 rounded bg-rose-600 text-white px-2.5 py-1 text-xs"
                    >
                      <Square className="h-3 w-3" /> Stop
                    </button>
                  </div>
                )}
              </div>

              <div className="rounded-lg bg-slate-950 text-slate-300 p-3 font-mono text-[11px] max-h-48 overflow-auto overscroll-contain space-y-0.5">
                {(logsQ.data?.lines || []).map((line, i) => (
                  <div key={i} className="whitespace-pre">
                    {line}
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0 space-y-3">
              <h3 className="text-sm font-semibold">Detected LXC Network Interfaces</h3>
              <div className="space-y-2 text-xs">
                {(interfacesQ.data || []).map((iface) => (
                  <div
                    key={iface.name}
                    className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-slate-200 dark:border-slate-800 p-2.5"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="font-mono font-semibold">
                        {iface.name}{" "}
                        {iface.vlan_id != null && (
                          <span className="ml-1 rounded bg-sky-500/15 text-sky-400 px-1.5 py-0.5 text-[10px]">
                            VLAN {iface.vlan_id}
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-slate-400 break-all">
                        {[...iface.ipv4_addresses, ...iface.ipv6_addresses].join(", ") || "No IP"}
                      </div>
                    </div>
                    <div className="text-left sm:text-right font-mono shrink-0">
                      <div
                        className={
                          iface.is_usable_for_mdns ? "text-emerald-500" : "text-slate-400"
                        }
                      >
                        {iface.operstate} · {iface.multicast ? "MULTICAST" : "NO-MCAST"}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* avahi-daemon.conf Structured Editor */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">avahi-daemon.conf Editor</h3>
                <p className="text-xs text-slate-400">
                  Atomic write with automatic backup and rollback if Avahi reload fails
                </p>
              </div>
              {isAdmin && (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void handlePreviewDiff()}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium"
                  >
                    Preview Diff
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleSaveConfig()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 text-white px-3.5 py-1.5 text-xs font-medium"
                  >
                    <Save className="h-3.5 w-3.5" />
                    Save & Reload Avahi
                  </button>
                </div>
              )}
            </div>

            {diffPreview !== null && (
              <pre className="rounded-lg bg-slate-950 text-emerald-300 p-3 text-xs font-mono max-h-64 overflow-auto">
                {diffPreview}
              </pre>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
              <div>
                <label className="block font-medium mb-1">[server] host-name</label>
                <input
                  disabled={!isAdmin}
                  value={confSections.server?.["host-name"] || ""}
                  onChange={(e) => setConfField("server", "host-name", e.target.value)}
                  placeholder="default host"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">[server] allow-interfaces</label>
                <input
                  disabled={!isAdmin}
                  value={confSections.server?.["allow-interfaces"] || ""}
                  onChange={(e) => setConfField("server", "allow-interfaces", e.target.value)}
                  placeholder="eth0, eth1"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">[server] deny-interfaces</label>
                <input
                  disabled={!isAdmin}
                  value={confSections.server?.["deny-interfaces"] || ""}
                  onChange={(e) => setConfField("server", "deny-interfaces", e.target.value)}
                  placeholder="eth2"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">[server] use-ipv4</label>
                <select
                  disabled={!isAdmin}
                  value={confSections.server?.["use-ipv4"] || "yes"}
                  onChange={(e) => setConfField("server", "use-ipv4", e.target.value)}
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5"
                >
                  <option value="yes">yes</option>
                  <option value="no">no</option>
                </select>
              </div>
              <div>
                <label className="block font-medium mb-1">[server] use-ipv6</label>
                <select
                  disabled={!isAdmin}
                  value={confSections.server?.["use-ipv6"] || "yes"}
                  onChange={(e) => setConfField("server", "use-ipv6", e.target.value)}
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5"
                >
                  <option value="yes">yes</option>
                  <option value="no">no</option>
                </select>
              </div>
              <div>
                <label className="block font-medium mb-1">[wide-area] enable-wide-area</label>
                <select
                  disabled={!isAdmin}
                  value={confSections["wide-area"]?.["enable-wide-area"] || "yes"}
                  onChange={(e) => setConfField("wide-area", "enable-wide-area", e.target.value)}
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5"
                >
                  <option value="yes">yes</option>
                  <option value="no">no</option>
                </select>
              </div>
              <div>
                <label className="block font-medium mb-1">[publish] publish-hinfo</label>
                <select
                  disabled={!isAdmin}
                  value={confSections.publish?.["publish-hinfo"] || "no"}
                  onChange={(e) => setConfField("publish", "publish-hinfo", e.target.value)}
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5"
                >
                  <option value="no">no</option>
                  <option value="yes">yes</option>
                </select>
              </div>
              <div>
                <label className="block font-medium mb-1">[reflector] enable-reflector</label>
                <select
                  disabled={!isAdmin}
                  value={confSections.reflector?.["enable-reflector"] || "no"}
                  onChange={(e) => setConfField("reflector", "enable-reflector", e.target.value)}
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5"
                >
                  <option value="no">no (default — no Avahi reflection unless configured)</option>
                  <option value="yes">yes (Native Avahi Reflector)</option>
                </select>
              </div>
              <div>
                <label className="block font-medium mb-1">[reflector] reflect-filters</label>
                <input
                  disabled={!isAdmin}
                  value={confSections.reflector?.["reflect-filters"] || ""}
                  onChange={(e) => setConfField("reflector", "reflect-filters", e.target.value)}
                  placeholder="_airplay._tcp.local, _ipp._tcp.local"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>

            {/* Backups */}
            <div className="border-t border-slate-200 dark:border-slate-800 pt-4">
              <h4 className="text-xs font-semibold mb-2">Configuration Backups</h4>
              <div className="space-y-1.5 max-h-40 overflow-y-auto text-xs">
                {(backupsQ.data || []).length === 0 ? (
                  <div className="text-slate-400">No backups created yet.</div>
                ) : (
                  (backupsQ.data || []).map((b) => (
                    <div
                      key={b.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 px-3 py-1.5"
                    >
                      <span className="font-mono break-all min-w-0">
                        {b.id} · {formatBytes(b.size_bytes)} · {formatDateTime(b.created_at)}
                      </span>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => void handleRollback(b.id)}
                          className="shrink-0 inline-flex items-center gap-1 text-sky-500 hover:underline"
                        >
                          <RotateCcw className="h-3 w-3" />
                          Rollback
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
