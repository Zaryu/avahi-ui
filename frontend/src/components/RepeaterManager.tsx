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
  const [sourceIface, setSourceIface] = useState("");
  const [targetIface, setTargetIface] = useState("");
  const [bidirectional, setBidirectional] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const usableIfaces = interfaces.filter((i) => !i.is_loopback);
  const ifaceOptions = Array.from(
    new Set([
      ...usableIfaces.map((i) => i.name),
      ...(sourceIface ? [sourceIface] : []),
      ...(targetIface ? [targetIface] : []),
    ])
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
      setError(null);
    },
    onError: (err: Error) => setError(err.message),
  });

  const toggleMut = useMutation({
    mutationFn: (rep: InterfaceRepeater) =>
      api.updateRepeater(rep.id, {
        name: rep.name,
        description: rep.description,
        source_interface: rep.source_interface,
        target_interface: rep.target_interface,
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
    const first = usableIfaces[0]?.name || "eth0";
    const second = usableIfaces[1]?.name || (first === "eth0" ? "eth1" : "eth0");
    setEditingId(null);
    setSourceIface(first);
    setTargetIface(second);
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
    setSourceIface(rep.source_interface);
    setTargetIface(rep.target_interface);
    setBidirectional(rep.bidirectional);
    setEnabled(rep.enabled);
    setError(null);
    setFormOpen(true);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const src = sourceIface.trim();
    const dst = targetIface.trim();
    if (!src || !dst) {
      setError("Both source and target interfaces are required.");
      return;
    }
    if (src === dst) {
      setError("Source and target interfaces must be different.");
      return;
    }
    saveMut.mutate({
      id: editingId,
      payload: {
        name: name.trim(),
        description: description.trim(),
        source_interface: src,
        target_interface: dst,
        bidirectional,
        enabled,
      },
    });
  };

  const repeaters = repeatersQ.data || [];
  const activeCount = repeaters.filter((r) => r.enabled).length;

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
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
            Avahi and the Policy Reflector do not repeat mDNS traffic by default. Add interface pairs
            manually to bridge mDNS between specific interfaces or VLANs.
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
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-sm">{rep.name}</span>
                  <span className="inline-flex items-center gap-1.5 rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 font-mono text-xs">
                    <span>{getIfaceLabel(rep.source_interface, interfaces)}</span>
                    {rep.bidirectional ? (
                      <ArrowLeftRight className="h-3.5 w-3.5 text-sky-500" />
                    ) : (
                      <ArrowRight className="h-3.5 w-3.5 text-sky-500" />
                    )}
                    <span>{getIfaceLabel(rep.target_interface, interfaces)}</span>
                  </span>
                  <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                    {rep.bidirectional ? "Bidirectional" : "One-way"}
                  </span>
                </div>
                {rep.description && (
                  <div className="text-xs text-slate-500 dark:text-slate-400">{rep.description}</div>
                )}
              </div>

              <div className="flex items-center gap-2.5">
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
          className="rounded-lg border border-sky-500/30 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-3"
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

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div>
              <label className="block font-medium mb-1">Source Interface</label>
              {ifaceOptions.length > 0 ? (
                <select
                  value={sourceIface}
                  onChange={(e) => setSourceIface(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-sm"
                >
                  {ifaceOptions.map((n) => (
                    <option key={`src-${n}`} value={n}>
                      {getIfaceLabel(n, interfaces)}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  required
                  value={sourceIface}
                  onChange={(e) => setSourceIface(e.target.value)}
                  placeholder="eth0"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-sm"
                />
              )}
            </div>

            <div>
              <label className="block font-medium mb-1">Target Interface</label>
              {ifaceOptions.length > 0 ? (
                <select
                  value={targetIface}
                  onChange={(e) => setTargetIface(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-sm"
                >
                  {ifaceOptions.map((n) => (
                    <option key={`dst-${n}`} value={n}>
                      {getIfaceLabel(n, interfaces)}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  required
                  value={targetIface}
                  onChange={(e) => setTargetIface(e.target.value)}
                  placeholder="eth1"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-sm"
                />
              )}
            </div>

            <div>
              <label className="block font-medium mb-1">Direction</label>
              <select
                value={bidirectional ? "bidirectional" : "one_way"}
                onChange={(e) => setBidirectional(e.target.value === "bidirectional")}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-sm"
              >
                <option value="bidirectional">↔ Bidirectional (queries &amp; replies both ways)</option>
                <option value="one_way">→ One-way (source to target only)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block font-medium mb-1">Name (optional)</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={`${sourceIface || "eth0"} ${bidirectional ? "↔" : "→"} ${targetIface || "eth1"}`}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-sm"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Description (optional)</label>
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Bridge IoT VLAN to Main LAN"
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
