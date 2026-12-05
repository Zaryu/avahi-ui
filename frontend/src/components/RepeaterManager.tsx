import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftRight, ArrowRight, Pencil, Plus, Radio, Trash2, X } from "lucide-react";
import { api } from "../api/client";
import type { InterfaceInfo, InterfaceRepeater, RepeaterPayload } from "../api/types";
import { useAuth } from "../hooks/useAuth";

function getIfaceLabel(ifaceName: string, interfaces: InterfaceInfo[]): string {
  const found = interfaces.find((i) => i.name === ifaceName);
  if (found?.vlan_id != null) {
    return `${ifaceName} (VLAN ${found.vlan_id})`;
  }
  return ifaceName;
}

function countDistinctLinks(
  sources: string[],
  targets: string[],
  bidirectional: boolean
): number {
  const pairs = new Set<string>();
  for (const s of sources) {
    for (const t of targets) {
      if (s && t && s !== t) {
        pairs.add(`${s}->${t}`);
        if (bidirectional) {
          pairs.add(`${t}->${s}`);
        }
      }
    }
  }
  return pairs.size;
}

function isMeshRepeater(rep: InterfaceRepeater): boolean {
  if (!rep.bidirectional || rep.source_interfaces.length < 2) {
    return false;
  }
  if (rep.source_interfaces.length !== rep.target_interfaces.length) {
    return false;
  }
  const srcSet = new Set(rep.source_interfaces);
  return rep.target_interfaces.every((t) => srcSet.has(t));
}

export function RepeaterManager({ interfaces }: { interfaces: InterfaceInfo[] }) {
  const { isAdmin } = useAuth();
  const qc = useQueryClient();

  const repeatersQ = useQuery({
    queryKey: ["repeaters"],
    queryFn: api.listRepeaters,
  });

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [sourceInterfaces, setSourceInterfaces] = useState<string[]>([]);
  const [targetInterfaces, setTargetInterfaces] = useState<string[]>([]);
  const [customIface, setCustomIface] = useState("");
  const [bidirectional, setBidirectional] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const usableIfaces = interfaces.filter((i) => !i.is_loopback);
  const ifaceOptions = Array.from(
    new Set([...usableIfaces.map((i) => i.name), ...sourceInterfaces, ...targetInterfaces])
  );

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ["repeaters"] });
    void qc.invalidateQueries({ queryKey: ["filter-settings"] });
    void qc.invalidateQueries({ queryKey: ["mdns-status"] });
    void qc.invalidateQueries({ queryKey: ["dashboard-summary"] });
    void qc.invalidateQueries({ queryKey: ["mdns-config"] });
  };

  const saveMut = useMutation({
    mutationFn: (vars: { payload: RepeaterPayload; id: number | null }) =>
      vars.id ? api.updateRepeater(vars.id, vars.payload) : api.createRepeater(vars.payload),
    onSuccess: () => {
      invalidateAll();
      setFormOpen(false);
      setEditingId(null);
      setCustomIface("");
      setError(null);
    },
    onError: (err: Error) => setError(err.message),
  });

  const toggleMut = useMutation({
    mutationFn: (rep: InterfaceRepeater) =>
      api.updateRepeater(rep.id, {
        name: rep.name,
        description: rep.description,
        source_interfaces: rep.source_interfaces,
        target_interfaces: rep.target_interfaces,
        bidirectional: rep.bidirectional,
        enabled: !rep.enabled,
      }),
    onSuccess: invalidateAll,
    onError: (err: Error) => setError(err.message),
  });

  const deleteMut = useMutation({
    mutationFn: (id: number) => api.deleteRepeater(id),
    onSuccess: invalidateAll,
    onError: (err: Error) => setError(err.message),
  });

  const openCreateForm = () => {
    const first = usableIfaces[0]?.name;
    const second = usableIfaces[1]?.name;
    setEditingId(null);
    setSourceInterfaces(first ? [first] : []);
    setTargetInterfaces(second ? [second] : []);
    setCustomIface("");
    setBidirectional(true);
    setEnabled(true);
    setName("");
    setDescription("");
    setError(null);
    setFormOpen(true);
  };

  const openEditForm = (rep: InterfaceRepeater) => {
    setEditingId(rep.id);
    setName(rep.name);
    setDescription(rep.description);
    setSourceInterfaces([...rep.source_interfaces]);
    setTargetInterfaces([...rep.target_interfaces]);
    setCustomIface("");
    setBidirectional(rep.bidirectional);
    setEnabled(rep.enabled);
    setError(null);
    setFormOpen(true);
  };

  const toggleInterface = (
    current: string[],
    setter: (next: string[]) => void,
    iface: string
  ) => {
    if (current.includes(iface)) {
      setter(current.filter((item) => item !== iface));
    } else {
      setter([...current, iface]);
    }
  };

  const addCustomTo = (current: string[], setter: (next: string[]) => void) => {
    const trimmed = customIface.trim();
    if (!trimmed) return;
    if (!current.includes(trimmed)) {
      setter([...current, trimmed]);
    }
    setCustomIface("");
  };

  const effectiveLinksCount = countDistinctLinks(
    sourceInterfaces,
    targetInterfaces,
    bidirectional
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (sourceInterfaces.length === 0 || targetInterfaces.length === 0) {
      setError("Select at least one source interface and one target interface.");
      return;
    }
    if (effectiveLinksCount === 0) {
      setError("Repeater must link at least two distinct interfaces.");
      return;
    }
    saveMut.mutate({
      id: editingId,
      payload: {
        name: name.trim(),
        description: description.trim(),
        source_interfaces: sourceInterfaces,
        target_interfaces: targetInterfaces,
        bidirectional,
        enabled,
      },
    });
  };

  const repeaters = repeatersQ.data || [];
  const activeCount = repeaters.filter((r) => r.enabled).length;

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <Radio className="h-4 w-4 text-sky-500" />
            <h2 className="text-base font-semibold">Interface Repeaters</h2>
            {activeCount === 0 ? (
              <span className="rounded-full bg-amber-500/15 px-2.5 py-0.5 text-xs font-medium text-amber-600 dark:text-amber-300">
                0 active — repeating disabled
              </span>
            ) : (
              <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-600 dark:text-emerald-300">
                {activeCount} active
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Avahi and the Policy Reflector do not repeat mDNS traffic by default. Add interface
            repeaters manually (e.g. <span className="font-mono">og, eg, ug ↔ og, eg, ug</span> for
            full mesh, or <span className="font-mono">og, eg, ug → iot</span> so LAN floors can
            query &amp; discover IoT devices without leaking LAN announcements back to IoT).
          </p>
        </div>

        {isAdmin && (
          <button
            type="button"
            onClick={openCreateForm}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3.5 py-2 text-xs font-medium"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Repeater
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
          {error}
        </div>
      )}

      {repeaters.length === 0 ? (
        <div className="rounded-lg border border-dashed border-amber-500/40 bg-amber-500/5 px-4 py-4 text-xs text-amber-700 dark:text-amber-200">
          No interface repeaters configured. Avahi and the Policy Reflector do not repeat mDNS
          traffic by default — add an interface repeater manually to bridge traffic between specific
          VLANs/interfaces.
        </div>
      ) : (
        <div className="divide-y divide-slate-100 dark:divide-slate-800/70 rounded-lg border border-slate-200 dark:border-slate-800">
          {repeaters.map((rep) => (
            <div
              key={rep.id}
              className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 ${
                rep.enabled ? "" : "opacity-55"
              }`}
            >
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-sm">{rep.name}</span>
                  <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                    {isMeshRepeater(rep)
                      ? "Bidirectional (Mesh)"
                      : rep.bidirectional
                        ? "Bidirectional"
                        : "Directional"}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
                  {rep.source_interfaces.map((iface) => (
                    <span
                      key={`row-${rep.id}-s-${iface}`}
                      className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5"
                    >
                      {getIfaceLabel(iface, interfaces)}
                    </span>
                  ))}
                  {rep.bidirectional ? (
                    <ArrowLeftRight className="h-3.5 w-3.5 text-sky-500 mx-0.5 shrink-0" />
                  ) : (
                    <ArrowRight className="h-3.5 w-3.5 text-sky-500 mx-0.5 shrink-0" />
                  )}
                  {rep.target_interfaces.map((iface) => (
                    <span
                      key={`row-${rep.id}-t-${iface}`}
                      className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5"
                    >
                      {getIfaceLabel(iface, interfaces)}
                    </span>
                  ))}
                </div>

                {rep.description && (
                  <div className="text-xs text-slate-500 dark:text-slate-400">{rep.description}</div>
                )}
              </div>

              <div className="flex items-center gap-2.5 shrink-0">
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={!isAdmin || toggleMut.isPending}
                    checked={rep.enabled}
                    onChange={() => toggleMut.mutate(rep)}
                  />
                  {rep.enabled ? "Enabled" : "Disabled"}
                </label>
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      onClick={() => openEditForm(rep)}
                      className="p-1 text-slate-400 hover:text-sky-500"
                      title="Edit repeater"
                    >
                      <Pencil className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => deleteMut.mutate(rep.id)}
                      className="p-1 text-slate-400 hover:text-rose-500"
                      title="Delete repeater"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {formOpen && isAdmin && (
        <form
          onSubmit={handleSubmit}
          className="rounded-lg border border-sky-500/30 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-4"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold">
              {editingId ? "Edit Interface Repeater" : "New Interface Repeater"}
            </h3>
            <button
              type="button"
              onClick={() => {
                setFormOpen(false);
                setError(null);
              }}
              className="p-1 text-slate-400 hover:text-slate-200"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <label className="font-medium">Source Interfaces</label>
                <div className="flex items-center gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setSourceInterfaces(ifaceOptions)}
                    className="text-sky-600 dark:text-sky-400 hover:underline"
                  >
                    All
                  </button>
                  <button
                    type="button"
                    onClick={() => setSourceInterfaces([])}
                    className="text-slate-500 hover:underline"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ifaceOptions.length === 0 ? (
                  <span className="text-slate-400">
                    No interfaces detected yet — add one below.
                  </span>
                ) : (
                  ifaceOptions.map((iface) => (
                    <button
                      key={`src-pill-${iface}`}
                      type="button"
                      onClick={() =>
                        toggleInterface(sourceInterfaces, setSourceInterfaces, iface)
                      }
                      className={`rounded-md px-2.5 py-1 text-xs font-mono border transition-colors ${
                        sourceInterfaces.includes(iface)
                          ? "bg-sky-600 text-white border-sky-600"
                          : "border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300"
                      }`}
                    >
                      {getIfaceLabel(iface, interfaces)}
                    </button>
                  ))
                )}
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <label className="font-medium">Target Interfaces</label>
                <div className="flex items-center gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() => {
                      setTargetInterfaces([...sourceInterfaces]);
                      setBidirectional(true);
                    }}
                    className="text-sky-600 dark:text-sky-400 hover:underline"
                  >
                    Same as Source (Mesh)
                  </button>
                  <button
                    type="button"
                    onClick={() => setTargetInterfaces(ifaceOptions)}
                    className="text-sky-600 dark:text-sky-400 hover:underline"
                  >
                    All
                  </button>
                  <button
                    type="button"
                    onClick={() => setTargetInterfaces([])}
                    className="text-slate-500 hover:underline"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ifaceOptions.length === 0 ? (
                  <span className="text-slate-400">
                    No interfaces detected yet — add one below.
                  </span>
                ) : (
                  ifaceOptions.map((iface) => (
                    <button
                      key={`dst-pill-${iface}`}
                      type="button"
                      onClick={() =>
                        toggleInterface(targetInterfaces, setTargetInterfaces, iface)
                      }
                      className={`rounded-md px-2.5 py-1 text-xs font-mono border transition-colors ${
                        targetInterfaces.includes(iface)
                          ? "bg-sky-600 text-white border-sky-600"
                          : "border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300"
                      }`}
                    >
                      {getIfaceLabel(iface, interfaces)}
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-2 text-xs">
            <input
              value={customIface}
              onChange={(e) => setCustomIface(e.target.value)}
              placeholder="Custom interface (e.g. og, eg, ug, eth3)"
              className="w-full sm:flex-1 min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-xs"
            />
            <div className="flex flex-wrap gap-2 shrink-0">
              <button
                type="button"
                onClick={() => addCustomTo(sourceInterfaces, setSourceInterfaces)}
                className="flex-1 sm:flex-none rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-medium hover:border-sky-500"
              >
                + Add to Source
              </button>
              <button
                type="button"
                onClick={() => addCustomTo(targetInterfaces, setTargetInterfaces)}
                className="flex-1 sm:flex-none rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-medium hover:border-sky-500"
              >
                + Add to Target
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono break-all min-w-0">
              <span className="text-slate-700 dark:text-slate-200">
                {sourceInterfaces.length ? sourceInterfaces.join(", ") : "(select source)"}
              </span>
              <span className="mx-2 text-sky-500">{bidirectional ? "↔" : "→"}</span>
              <span className="text-slate-700 dark:text-slate-200">
                {targetInterfaces.length ? targetInterfaces.join(", ") : "(select target)"}
              </span>
            </div>
            <span
              className={
                effectiveLinksCount > 0
                  ? "text-emerald-600 dark:text-emerald-400"
                  : "text-amber-600 dark:text-amber-400"
              }
            >
              {effectiveLinksCount > 0
                ? `${effectiveLinksCount} cross-interface path(s)`
                : "Needs at least 2 distinct interfaces"}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div>
              <label className="block font-medium mb-1">Direction</label>
              <select
                value={bidirectional ? "bidirectional" : "directional"}
                onChange={(e) => setBidirectional(e.target.value === "bidirectional")}
                className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-sm"
              >
                <option value="bidirectional">↔ Bidirectional (both sides discover each other / mesh)</option>
                <option value="directional">→ Directional (source discovers target: queries →, responses ←)</option>
              </select>
            </div>
            <div>
              <label className="block font-medium mb-1">Name (optional)</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={`${sourceInterfaces.join(", ") || "og, eg, ug"} ${
                  bidirectional ? "↔" : "→"
                } ${targetInterfaces.join(", ") || "iot"}`}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-sm"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Description (optional)</label>
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Bridge LAN floors or IoT VLAN"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-sm"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              Repeater enabled
            </label>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setFormOpen(false);
                  setError(null);
                }}
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saveMut.isPending}
                className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-1.5 text-xs font-medium disabled:opacity-50"
              >
                {saveMut.isPending ? "Saving..." : editingId ? "Update Repeater" : "Create Repeater"}
              </button>
            </div>
          </div>
        </form>
      )}
    </div>
  );
}
