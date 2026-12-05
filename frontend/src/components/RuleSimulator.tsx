import { useState } from "react";
import { Play } from "lucide-react";
import { api } from "../api/client";
import type { InterfaceInfo, RuleSimulateResult } from "../api/types";
import { ActionBadge } from "./Badges";

export function RuleSimulator({ interfaces }: { interfaces: InterfaceInfo[] }) {
  const [srcInterface, setSrcInterface] = useState(interfaces[1]?.name || "eth1");
  const [dstInterface, setDstInterface] = useState(interfaces[0]?.name || "eth0");
  const [srcIp, setSrcIp] = useState("192.168.20.40");
  const [packetType, setPacketType] = useState<"query" | "response">("query");
  const [serviceType, setServiceType] = useState("_airplay._tcp");
  const [instanceName, setInstanceName] = useState("");
  const [hostname, setHostname] = useState("");
  const [recordType, setRecordType] = useState("PTR");
  const [result, setResult] = useState<RuleSimulateResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    setError(null);
    try {
      const res = await api.simulateRule({
        src_interface: srcInterface,
        dst_interface: dstInterface,
        src_ip: srcIp,
        packet_type: packetType,
        service_type: serviceType || undefined,
        instance_name: instanceName || undefined,
        hostname: hostname || undefined,
        record_type: recordType,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4">
      <div>
        <h3 className="text-base font-semibold">Rule Simulator (Dry Run)</h3>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Test an mDNS packet against your priority chain without sending multicast traffic.
        </p>
      </div>

      <form onSubmit={(e) => void handleRun(e)} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-8 gap-3 items-end">
        <div>
          <label className="block text-xs font-medium mb-1">Source Iface</label>
          <input
            value={srcInterface}
            onChange={(e) => setSrcInterface(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          />
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Target Iface</label>
          <input
            value={dstInterface}
            onChange={(e) => setDstInterface(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          />
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Packet</label>
          <select
            value={packetType}
            onChange={(e) => setPacketType(e.target.value as "query" | "response")}
            className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          >
            <option value="query">QUERY</option>
            <option value="response">RESPONSE</option>
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Source IP</label>
          <input
            value={srcIp}
            onChange={(e) => setSrcIp(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          />
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Service Type</label>
          <input
            value={serviceType}
            onChange={(e) => setServiceType(e.target.value)}
            placeholder="_airplay._tcp"
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          />
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Instance / Host</label>
          <input
            value={instanceName || hostname}
            onChange={(e) => {
              setInstanceName(e.target.value);
              setHostname(e.target.value);
            }}
            placeholder="optional"
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          />
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Record Type</label>
          <select
            value={recordType}
            onChange={(e) => setRecordType(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-sm font-mono"
          >
            <option value="PTR">PTR</option>
            <option value="SRV">SRV</option>
            <option value="TXT">TXT</option>
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
          </select>
        </div>
        <button
          type="submit"
          disabled={running}
          className="w-full sm:col-span-2 lg:col-span-1 inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-1.5 text-sm font-medium h-[34px]"
        >
          <Play className="h-4 w-4" />
          {running ? "Testing..." : "Simulate"}
        </button>
      </form>

      {error && (
        <div className="text-sm text-rose-500">{error}</div>
      )}

      {result && (
        <div className="space-y-3 border-t border-slate-200 dark:border-slate-800 pt-3">
          {!result.repeater_configured && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200">
              No enabled Interface Repeater links{" "}
              <span className="font-mono font-semibold">{srcInterface}</span> →{" "}
              <span className="font-mono font-semibold">{dstInterface}</span>. Traffic will not
              be repeated until you add a matching Interface Repeater above.
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <ActionBadge action={result.final_action} />
            <span className="text-sm">
              Matched:{" "}
              <strong className="font-semibold">{result.matched_rule_name}</strong>
              {result.matched_default_policy && " (fallback default policy)"}
              {result.matched_repeater && (
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {" "}
                  · via repeater: {result.matched_repeater.name}
                </span>
              )}
            </span>
          </div>

          {result.trace.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] text-xs text-left">
                <thead>
                  <tr className="text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                    <th className="py-1.5 pr-3">Priority</th>
                    <th className="py-1.5 pr-3">Rule</th>
                    <th className="py-1.5 pr-3">Action</th>
                    <th className="py-1.5 pr-3">Match</th>
                    <th className="py-1.5">Evaluation Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {result.trace.map((step, i) => (
                    <tr key={`${step.rule_id}-${i}`}>
                      <td className="py-1.5 pr-3 font-mono">{step.priority}</td>
                      <td className="py-1.5 pr-3 font-medium">{step.rule_name}</td>
                      <td className="py-1.5 pr-3 uppercase font-mono">{step.action}</td>
                      <td className="py-1.5 pr-3">
                        <span
                          className={
                            step.matched
                              ? "text-emerald-600 dark:text-emerald-400 font-semibold"
                              : "text-slate-400"
                          }
                        >
                          {step.matched ? "YES" : "NO"}
                        </span>
                      </td>
                      <td className="py-1.5 text-slate-600 dark:text-slate-300">{step.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
