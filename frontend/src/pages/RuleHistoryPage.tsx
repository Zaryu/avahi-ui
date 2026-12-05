import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Download, ShieldPlus } from "lucide-react";
import { api } from "../api/client";
import { ActionBadge, RepeatBadge, formatDateTime } from "../components/Badges";
import { useAuth } from "../hooks/useAuth";

const ACTION_FILTERS = [
  { id: "all", label: "All Decisions" },
  { id: "blocked", label: "Blocked Only" },
  { id: "allowed", label: "Allowed Only" },
  { id: "logged", label: "Logged Only" },
];

export function RuleHistoryPage() {
  const { isAdmin } = useAuth();
  const navigate = useNavigate();

  const [action, setAction] = useState("all");
  const [ruleId, setRuleId] = useState<string>("");
  const [srcInterface, setSrcInterface] = useState("");
  const [dstInterface, setDstInterface] = useState("");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);

  const rulesQ = useQuery({ queryKey: ["rules"], queryFn: api.listRules });
  const interfacesQ = useQuery({ queryKey: ["mdns-interfaces"], queryFn: api.listInterfaces });
  const historyQ = useQuery({
    queryKey: ["rule-history", action, ruleId, srcInterface, dstInterface, q, offset],
    queryFn: () =>
      api.listRuleHistory({
        action,
        rule_id: ruleId ? Number(ruleId) : undefined,
        src_interface: srcInterface || undefined,
        dst_interface: dstInterface || undefined,
        q: q || undefined,
        limit: 50,
        offset,
      }),
    refetchInterval: 10000,
  });

  const exportUrl = `/api/v1/rule-history?format=csv&action=${encodeURIComponent(action)}&src_interface=${encodeURIComponent(srcInterface)}&dst_interface=${encodeURIComponent(dstInterface)}&q=${encodeURIComponent(q)}${ruleId ? `&rule_id=${encodeURIComponent(ruleId)}` : ""}`;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Rule History</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Audit trail showing whether mDNS packets were blocked, allowed, or logged and why
          </p>
        </div>

        <a
          href={exportUrl}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <Download className="h-3.5 w-3.5" />
          Export CSV
        </a>
      </div>

      {/* Action Filter Pills */}
      <div className="flex gap-2 overflow-x-auto pb-1 -mx-1 px-1">
        {ACTION_FILTERS.map((f) => (
          <button
            key={f.id}
            type="button"
            onClick={() => {
              setAction(f.id);
              setOffset(0);
            }}
            className={`whitespace-nowrap shrink-0 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors ${
              action === f.id
                ? "bg-sky-600 text-white"
                : "border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300"
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      {/* Filter Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <input
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOffset(0);
          }}
          placeholder="Search service, record, IP, rule..."
          className="lg:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
        />
        <select
          value={ruleId}
          onChange={(e) => {
            setRuleId(e.target.value);
            setOffset(0);
          }}
          className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
        >
          <option value="">All Rules</option>
          {(rulesQ.data || []).map((r) => (
            <option key={r.id} value={r.id}>
              {r.name}
            </option>
          ))}
        </select>
        <select
          value={srcInterface}
          onChange={(e) => {
            setSrcInterface(e.target.value);
            setOffset(0);
          }}
          className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
        >
          <option value="">Any Source NIC</option>
          {(interfacesQ.data || []).map((i) => (
            <option key={`src-${i.name}`} value={i.name}>
              From: {i.name}
            </option>
          ))}
        </select>
        <select
          value={dstInterface}
          onChange={(e) => {
            setDstInterface(e.target.value);
            setOffset(0);
          }}
          className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
        >
          <option value="">Any Target NIC</option>
          {(interfacesQ.data || []).map((i) => (
            <option key={`dst-${i.name}`} value={i.name}>
              To: {i.name}
            </option>
          ))}
        </select>
      </div>

      {/* Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full min-w-[820px] text-sm text-left">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Decision</th>
              <th className="px-4 py-3">Matched Rule</th>
              <th className="px-4 py-3">Direction</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Service / Record</th>
              <th className="px-4 py-3 text-right">Quick Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {(historyQ.data?.items || []).length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                  No matching rule history records found.
                </td>
              </tr>
            ) : (
              (historyQ.data?.items || []).map((item) => (
                <tr key={item.id}>
                  <td className="px-4 py-3 text-xs text-slate-500 whitespace-nowrap">
                    {formatDateTime(item.timestamp)}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <ActionBadge action={item.action} />
                      <RepeatBadge count={item.repeat_count} />
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs font-medium">
                    {item.rule_name}
                    {item.matched_default_policy && (
                      <span className="ml-1.5 rounded bg-slate-200 dark:bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-500">
                        default
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">
                    {item.src_interface} →{" "}
                    {item.dst_interfaces.length ? item.dst_interfaces.join(", ") : "*"}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">{item.src_ip}</td>
                  <td className="px-4 py-3 text-xs max-w-xs break-all">
                    <div className="font-mono font-medium">
                      {item.service_type || item.record_name}
                    </div>
                    <div className="text-[11px] text-slate-400 font-mono">
                      {item.packet_type.toUpperCase()} · {item.record_type} · {item.record_name}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    {isAdmin && item.action === "blocked" && (
                      <button
                        type="button"
                        onClick={() =>
                          navigate("/rules", {
                            state: {
                              prefillRule: {
                                name: `Allow ${item.service_type || item.record_name} from ${item.src_interface}`,
                                action: "allow",
                                priority: 5,
                                source_interfaces: [item.src_interface],
                                target_interfaces: item.dst_interfaces.length
                                  ? item.dst_interfaces
                                  : ["*"],
                                service_types: item.service_type ? [item.service_type] : [],
                              },
                            },
                          })
                        }
                        className="inline-flex items-center gap-1 rounded border border-emerald-500/40 px-2.5 py-1 text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/10"
                      >
                        <ShieldPlus className="h-3.5 w-3.5" />
                        Allow Exception
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
        <span>Total entries: {historyQ.data?.total ?? 0}</span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - 50))}
            className="rounded border border-slate-300 dark:border-slate-700 px-3 py-1 disabled:opacity-40"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={offset + 50 >= (historyQ.data?.total ?? 0)}
            onClick={() => setOffset(offset + 50)}
            className="rounded border border-slate-300 dark:border-slate-700 px-3 py-1 disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
