import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  Pause,
  Play,
  Radio,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import type { TimeRange } from "../api/types";
import { ActionBadge, RepeatBadge, formatBytes, formatUptime } from "../components/Badges";
import { useLiveStream } from "../hooks/useLiveStream";

const RANGES: TimeRange[] = ["1h", "6h", "24h", "7d", "30d"];

export function DashboardPage() {
  const [range, setRange] = useState<TimeRange>("24h");
  const { events, paused, setPaused, connected, clear } = useLiveStream(true);

  const summaryQ = useQuery({
    queryKey: ["dashboard-summary", range],
    queryFn: () => api.getDashboardSummary(range),
    refetchInterval: 10000,
  });

  const timeseriesQ = useQuery({
    queryKey: ["dashboard-timeseries", range],
    queryFn: () => api.getDashboardTimeseries(range),
    refetchInterval: 15000,
  });

  const breakdownsQ = useQuery({
    queryKey: ["dashboard-breakdowns", range],
    queryFn: () => api.getDashboardBreakdowns(range),
    refetchInterval: 15000,
  });

  const summary = summaryQ.data;
  const points = (timeseriesQ.data?.points || []).map((pt) => ({
    ...pt,
    label: new Date(pt.bucket).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    }),
  }));
  const breakdowns = breakdownsQ.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Dashboard</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Real-time mDNS traffic, discovered services, and rule enforcement telemetry
          </p>
        </div>

        <div className="inline-flex max-w-full overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-1">
          {RANGES.map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRange(r)}
              className={`shrink-0 whitespace-nowrap rounded-md px-3 py-1 text-xs font-semibold transition-colors ${
                range === r
                  ? "bg-sky-600 text-white"
                  : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
              }`}
            >
              {r}
            </button>
          ))}
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Avahi Daemon</span>
            <Server className="h-4 w-4 text-sky-500" />
          </div>
          <div className="text-xl font-bold flex items-center gap-2">
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                summary?.avahi.active ? "bg-emerald-500" : "bg-rose-500"
              }`}
            />
            {summary?.avahi.active ? "Running" : summary?.avahi.active_state || "—"}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Uptime: {formatUptime(summary?.avahi.uptime_seconds)}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Filter Mode</span>
            <Activity className="h-4 w-4 text-indigo-500" />
          </div>
          <div className="text-xl font-bold">
            {summary?.reflector.filter_mode === "native_avahi"
              ? "Native Avahi"
              : "Policy Engine"}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Default: {summary?.reflector.default_policy.toUpperCase() || "ALLOW"} ·{" "}
            {(summary?.reflector.active_repeaters_count ?? 0) > 0
              ? `${summary?.reflector.active_repeaters_count} repeater(s)`
              : "Repeaters: 0 (off)"}{" "}
            · {summary?.interfaces_usable ?? 0}/{summary?.interfaces_total ?? 0} NICs
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Active Services</span>
            <Radio className="h-4 w-4 text-sky-500" />
          </div>
          <div className="text-2xl font-bold">
            {summary?.active_services_count ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {summary?.total_services_count ?? 0} seen total
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Allowed ({range})</span>
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">
            {summary?.allowed_count ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {summary?.queries_count ?? 0} queries · {summary?.responses_count ?? 0} responses
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Blocked ({range})</span>
            <ShieldAlert className="h-4 w-4 text-rose-500" />
          </div>
          <div className="text-2xl font-bold text-rose-600 dark:text-rose-400">
            {summary?.blocked_count ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {summary?.block_rate_pct ?? 0}% block rate · DB{" "}
            {formatBytes(summary?.db_size_bytes ?? 0)}
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0">
          <h2 className="text-sm font-semibold mb-4">
            mDNS Activity (Queries vs. Responses)
          </h2>
          <div className="h-64">
            {points.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-400">
                No mDNS metrics recorded in this window yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={points}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip />
                  <Area
                    type="monotone"
                    dataKey="queries"
                    stroke="#0ea5e9"
                    fill="#0ea5e9"
                    fillOpacity={0.2}
                    name="Queries"
                  />
                  <Area
                    type="monotone"
                    dataKey="responses"
                    stroke="#8b5cf6"
                    fill="#8b5cf6"
                    fillOpacity={0.2}
                    name="Responses"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <h2 className="text-sm font-semibold">
              Rule Decisions (Allowed vs. Blocked)
            </h2>
            <Link
              to="/rule-history"
              className="text-xs text-sky-600 dark:text-sky-400 hover:underline"
            >
              Inspect Rule History →
            </Link>
          </div>
          <div className="h-64">
            {points.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-400">
                No rule enforcement metrics recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={points}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="allowed" stackId="a" fill="#10b981" name="Allowed" />
                  <Bar dataKey="blocked" stackId="a" fill="#f43f5e" name="Blocked" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Breakdowns */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0">
          <h3 className="text-sm font-semibold mb-3">Top Service Types</h3>
          <div className="space-y-2 text-xs">
            {(breakdowns?.top_services || []).length === 0 && (
              <div className="text-slate-400">No services recorded yet.</div>
            )}
            {(breakdowns?.top_services || []).map((svc) => (
              <div
                key={svc.service_type}
                className="flex items-center justify-between gap-2 py-1 border-b border-slate-100 dark:border-slate-800/60"
              >
                <span className="font-mono truncate min-w-0">{svc.service_type}</span>
                <span className="shrink-0 whitespace-nowrap space-x-2">
                  <span className="text-emerald-500">{svc.allowed} ok</span>
                  <span className="text-rose-500">{svc.blocked} blk</span>
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0">
          <h3 className="text-sm font-semibold mb-3">Traffic by Interface / VLAN</h3>
          <div className="space-y-2 text-xs">
            {(breakdowns?.by_interface || []).length === 0 && (
              <div className="text-slate-400">No interface metrics yet.</div>
            )}
            {(breakdowns?.by_interface || []).map((item) => (
              <div
                key={item.interface}
                className="flex items-center justify-between gap-2 py-1 border-b border-slate-100 dark:border-slate-800/60"
              >
                <span className="font-mono font-semibold truncate min-w-0">{item.interface}</span>
                <span className="shrink-0 whitespace-nowrap space-x-2">
                  <span className="text-slate-400">{item.queries + item.responses} pkts</span>
                  <span className="text-emerald-500">{item.allowed} ok</span>
                  <span className="text-rose-500">{item.blocked} blk</span>
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0">
          <h3 className="text-sm font-semibold mb-3">Top Blocked Sources</h3>
          <div className="space-y-2 text-xs">
            {(breakdowns?.top_blocked_sources || []).length === 0 && (
              <div className="text-slate-400">Nothing blocked in this period.</div>
            )}
            {(breakdowns?.top_blocked_sources || []).map((src) => (
              <div
                key={`${src.src_ip}-${src.src_interface}`}
                className="flex items-center justify-between gap-2 py-1 border-b border-slate-100 dark:border-slate-800/60"
              >
                <span className="font-mono truncate min-w-0">
                  {src.src_ip}{" "}
                  <span className="text-slate-400">({src.src_interface})</span>
                </span>
                <span className="shrink-0 font-semibold text-rose-500">{src.hits}×</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live SSE Ticker */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                connected ? "bg-emerald-500 animate-pulse" : "bg-slate-400"
              }`}
            />
            <h3 className="text-sm font-semibold">Live mDNS & Rule Stream</h3>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPaused(!paused)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-medium"
            >
              {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              {paused ? "Resume" : "Pause"}
            </button>
            <button
              type="button"
              onClick={clear}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-medium"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear
            </button>
          </div>
        </div>

        <div className="max-h-72 sm:max-h-64 overflow-y-auto overscroll-contain divide-y divide-slate-100 dark:divide-slate-800/70 text-xs">
          {events.length === 0 ? (
            <div className="py-6 text-center text-slate-400">
              Listening for live mDNS announcements and rule evaluations...
            </div>
          ) : (
            events.map((ev, idx) => (
              <div
                key={`${ev.timestamp}-${idx}`}
                className="py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1.5 sm:gap-3"
              >
                <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 min-w-0">
                  {ev.kind === "rule_decision" && ev.action ? (
                    <ActionBadge action={ev.action} />
                  ) : (
                    <span className="shrink-0 whitespace-nowrap rounded bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] text-sky-400">
                      {ev.event_type || "MDNS"}
                    </span>
                  )}
                  <RepeatBadge count={ev.repeat_count ?? 1} />
                  <span className="font-mono break-all sm:truncate">
                    {ev.service_type || ev.record_name || ev.instance_name}
                  </span>
                  {ev.record_type && (
                    <span className="shrink-0 rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300">
                      {ev.packet_type ? `${ev.packet_type.toUpperCase()} · ` : ""}
                      {ev.record_type}
                    </span>
                  )}
                  {ev.rule_name && (
                    <span className="text-slate-400 break-words sm:truncate">via {ev.rule_name}</span>
                  )}
                </div>
                <div className="shrink-0 text-slate-400 font-mono text-[11px] sm:text-xs break-all sm:break-normal">
                  {ev.src_interface || ev.interface}
                  {ev.dst_interfaces?.length ? ` → ${ev.dst_interfaces.join(",")}` : ""} ·{" "}
                  {new Date(ev.timestamp).toLocaleTimeString()}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
