import { useEffect, useState } from "react";
import { X } from "lucide-react";
import type { InterfaceInfo, RuleAction, RulePayload } from "../api/types";

const RECORD_TYPE_OPTIONS = ["ALL", "PTR", "SRV", "TXT", "A", "AAAA"];
const COMMON_SERVICES = [
  "_ipp._tcp",
  "_ipps._tcp",
  "_airplay._tcp",
  "_raop._tcp",
  "_googlecast._tcp",
  "_hap._tcp",
  "_smb._tcp",
  "_http._tcp",
  "_ssh._tcp",
  "_spotify-connect._tcp",
];

interface RuleModalProps {
  open: boolean;
  initial?: Partial<RulePayload> & { id?: number };
  interfaces: InterfaceInfo[];
  discoveredServices: string[];
  onClose: () => void;
  onSave: (payload: RulePayload, ruleId?: number) => Promise<void>;
}

export function RuleModal({
  open,
  initial,
  interfaces,
  discoveredServices,
  onClose,
  onSave,
}: RuleModalProps) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [action, setAction] = useState<RuleAction>("allow");
  const [sourceInterfaces, setSourceInterfaces] = useState<string[]>(["*"]);
  const [targetInterfaces, setTargetInterfaces] = useState<string[]>(["*"]);
  const [sourceCidrsText, setSourceCidrsText] = useState("");
  const [serviceTypesText, setServiceTypesText] = useState("");
  const [instancePattern, setInstancePattern] = useState("");
  const [hostnamePattern, setHostnamePattern] = useState("");
  const [recordTypes, setRecordTypes] = useState<string[]>(["ALL"]);
  const [ipVersion, setIpVersion] = useState<"any" | "ipv4" | "ipv6">("any");
  const [logMatches, setLogMatches] = useState(true);
  const [lastMatch, setLastMatch] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setName(initial?.name || "");
    setDescription(initial?.description || "");
    setEnabled(initial?.enabled ?? true);
    setAction(initial?.action || "allow");
    setSourceInterfaces(
      initial?.source_interfaces?.length ? initial.source_interfaces : ["*"]
    );
    setTargetInterfaces(
      initial?.target_interfaces?.length ? initial.target_interfaces : ["*"]
    );
    setSourceCidrsText((initial?.source_cidrs || []).join(", "));
    setServiceTypesText((initial?.service_types || []).join(", "));
    setInstancePattern(initial?.instance_pattern || "");
    setHostnamePattern(initial?.hostname_pattern || "");
    setRecordTypes(
      initial?.record_types?.length ? initial.record_types : ["ALL"]
    );
    setIpVersion(initial?.ip_version || "any");
    setLogMatches(initial?.log_matches ?? true);
    setLastMatch(initial?.last_match ?? false);
  }, [open, initial]);

  useEffect(() => {
    if (!open) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  const ifaceNames = ["*", ...interfaces.map((i) => i.name)];
  const serviceSuggestions = Array.from(
    new Set([...discoveredServices, ...COMMON_SERVICES])
  );

  const toggleIface = (
    current: string[],
    setter: (next: string[]) => void,
    iface: string
  ) => {
    if (iface === "*") {
      setter(["*"]);
      return;
    }
    const withoutWild = current.filter((x) => x !== "*");
    if (withoutWild.includes(iface)) {
      const next = withoutWild.filter((x) => x !== iface);
      setter(next.length ? next : ["*"]);
    } else {
      setter([...withoutWild, iface]);
    }
  };

  const toggleRecordType = (rt: string) => {
    if (rt === "ALL") {
      setRecordTypes(["ALL"]);
      return;
    }
    const withoutAll = recordTypes.filter((x) => x !== "ALL");
    if (withoutAll.includes(rt)) {
      const next = withoutAll.filter((x) => x !== rt);
      setRecordTypes(next.length ? next : ["ALL"]);
    } else {
      setRecordTypes([...withoutAll, rt]);
    }
  };

  const appendServiceSuggestion = (svc: string) => {
    const existing = serviceTypesText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!existing.includes(svc)) {
      setServiceTypesText([...existing, svc].join(", "));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const payload: RulePayload = {
        name: name.trim(),
        description: description.trim(),
        enabled,
        action,
        source_interfaces: sourceInterfaces,
        target_interfaces: targetInterfaces,
        source_cidrs: sourceCidrsText
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        service_types: serviceTypesText
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        instance_pattern: instancePattern.trim() || null,
        hostname_pattern: hostnamePattern.trim() || null,
        record_types: recordTypes,
        ip_version: ipVersion,
        log_matches: logMatches,
        last_match: action === "log_only" ? false : lastMatch,
      };
      if (initial?.priority !== undefined) {
        payload.priority = initial.priority;
      }
      await onSave(payload, initial?.id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save rule");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="rule-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/60 p-0 sm:p-4 overflow-hidden"
    >
      <div className="w-full max-w-2xl max-h-[92dvh] sm:max-h-[90dvh] flex flex-col rounded-t-2xl sm:rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl overflow-hidden">
        <div className="shrink-0 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-4 sm:px-6 py-3.5 sm:py-4">
          <h3 id="rule-modal-title" className="text-lg font-semibold">
            {initial?.id ? "Edit Filter Rule" : "Create Filter Rule"}
          </h3>
          <button
            type="button"
            aria-label="Close modal"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col flex-1 min-h-0">
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain p-4 sm:p-6 space-y-4">
            {error && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300">
                {error}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="sm:col-span-2">
                <label className="block text-xs font-medium mb-1">Rule Name</label>
                <input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Allow AirPrint IoT to LAN"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Action</label>
                <select
                  value={action}
                  onChange={(e) => setAction(e.target.value as RuleAction)}
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                >
                  <option value="allow">ALLOW</option>
                  <option value="block">BLOCK</option>
                  <option value="log_only">LOG ONLY</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">Description</label>
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Optional note explaining why this rule exists (order is set by dragging rows)"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1.5">
                  Source Interfaces (Ingress)
                </label>
                <div className="flex flex-wrap gap-1.5">
                  {ifaceNames.map((iface) => (
                    <button
                      key={`src-${iface}`}
                      type="button"
                      onClick={() =>
                        toggleIface(sourceInterfaces, setSourceInterfaces, iface)
                      }
                      className={`rounded-md px-2.5 py-1 text-xs font-mono border ${
                        sourceInterfaces.includes(iface)
                          ? "bg-sky-600 text-white border-sky-600"
                          : "border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                      }`}
                    >
                      {iface === "*" ? "* (Any)" : iface}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1.5">
                  Target Interfaces (Egress)
                </label>
                <div className="flex flex-wrap gap-1.5">
                  {ifaceNames.map((iface) => (
                    <button
                      key={`dst-${iface}`}
                      type="button"
                      onClick={() =>
                        toggleIface(targetInterfaces, setTargetInterfaces, iface)
                      }
                      className={`rounded-md px-2.5 py-1 text-xs font-mono border ${
                        targetInterfaces.includes(iface)
                          ? "bg-sky-600 text-white border-sky-600"
                          : "border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                      }`}
                    >
                      {iface === "*" ? "* (Any)" : iface}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">
                Service Types (comma-separated, globs allowed, empty = any)
              </label>
              <input
                value={serviceTypesText}
                onChange={(e) => setServiceTypesText(e.target.value)}
                placeholder="_airplay._tcp, _ipp._tcp"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
              <div className="mt-1.5 flex flex-wrap gap-1">
                {serviceSuggestions.slice(0, 8).map((svc) => (
                  <button
                    key={svc}
                    type="button"
                    onClick={() => appendServiceSuggestion(svc)}
                    className="max-w-full truncate rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300 hover:bg-sky-500/20"
                  >
                    + {svc}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1">
                  Source CIDRs (comma-separated)
                </label>
                <input
                  value={sourceCidrsText}
                  onChange={(e) => setSourceCidrsText(e.target.value)}
                  placeholder="192.168.20.0/24, fd00:20::/64"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">IP Version</label>
                <select
                  value={ipVersion}
                  onChange={(e) =>
                    setIpVersion(e.target.value as "any" | "ipv4" | "ipv6")
                  }
                  className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                >
                  <option value="any">Any (IPv4 & IPv6)</option>
                  <option value="ipv4">IPv4 only</option>
                  <option value="ipv6">IPv6 only</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1">
                  Instance Pattern (glob or re:regex)
                </label>
                <input
                  value={instancePattern}
                  onChange={(e) => setInstancePattern(e.target.value)}
                  placeholder="LivingRoom* or re:^AppleTV"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">
                  Hostname Pattern (glob or re:regex)
                </label>
                <input
                  value={hostnamePattern}
                  onChange={(e) => setHostnamePattern(e.target.value)}
                  placeholder="printer*.local"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium mb-1.5">Record Types</label>
              <div className="flex flex-wrap gap-1.5">
                {RECORD_TYPE_OPTIONS.map((rt) => (
                  <button
                    key={rt}
                    type="button"
                    onClick={() => toggleRecordType(rt)}
                    className={`rounded-md px-2.5 py-1 text-xs font-mono border ${
                      recordTypes.includes(rt)
                        ? "bg-sky-600 text-white border-sky-600"
                        : "border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                    }`}
                  >
                    {rt}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2.5 pt-1">
              <div className="flex flex-wrap items-center gap-6">
                <label className="inline-flex items-center gap-2 text-sm cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                    className="rounded border-slate-400"
                  />
                  Rule enabled
                </label>
                <label className="inline-flex items-center gap-2 text-sm cursor-pointer">
                  <input
                    type="checkbox"
                    checked={logMatches}
                    onChange={(e) => setLogMatches(e.target.checked)}
                    className="rounded border-slate-400"
                  />
                  Log matches to Rule History
                </label>
              </div>

              <label
                className={`flex items-start gap-2 text-sm ${
                  action === "log_only" ? "opacity-50 cursor-not-allowed" : "cursor-pointer"
                }`}
              >
                <input
                  type="checkbox"
                  disabled={action === "log_only"}
                  checked={action === "log_only" ? false : lastMatch}
                  onChange={(e) => setLastMatch(e.target.checked)}
                  className="mt-1 shrink-0 rounded border-slate-400"
                />
                <span>
                  <span className="font-medium">Last match (OPNsense style)</span>
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    Continue evaluating rules below when matched. A later matching rule overrides
                    this one; unchecked rules stop evaluation immediately on first match.
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div className="shrink-0 flex flex-wrap justify-end gap-2.5 sm:gap-3 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 sm:px-6 py-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))]">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-2 text-sm font-medium disabled:opacity-50"
            >
              {saving ? "Saving..." : initial?.id ? "Update Rule" : "Create Rule"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
