import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  TouchSensor,
  closestCenter,
  useSensor,
  useSensors,
  type DragEndEvent,
} from "@dnd-kit/core";
import {
  SortableContext,
  arrayMove,
  sortableKeyboardCoordinates,
  useSortable,
  verticalListSortingStrategy,
} from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  GripVertical,
  Pencil,
  Plus,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import type { DefaultPolicy, FilterMode, FilterRule, RulePayload } from "../api/types";
import { ActionBadge, formatDateTime } from "../components/Badges";
import { RepeaterManager } from "../components/RepeaterManager";
import { RuleModal } from "../components/RuleModal";
import { RuleSimulator } from "../components/RuleSimulator";
import { useAuth } from "../hooks/useAuth";

function ruleToPayload(
  rule: FilterRule,
  overrides: Partial<RulePayload> = {}
): RulePayload {
  return {
    name: rule.name,
    description: rule.description,
    enabled: rule.enabled,
    priority: rule.priority,
    action: rule.action,
    source_interfaces: rule.source_interfaces,
    target_interfaces: rule.target_interfaces,
    source_cidrs: rule.source_cidrs,
    service_types: rule.service_types,
    instance_pattern: rule.instance_pattern,
    hostname_pattern: rule.hostname_pattern,
    record_types: rule.record_types,
    ip_version: rule.ip_version,
    log_matches: rule.log_matches,
    last_match: rule.last_match,
    ...overrides,
  };
}

function SortableRuleRow({
  rule,
  index,
  total,
  isAdmin,
  onMove,
  onToggle,
  onToggleLastMatch,
  onEdit,
  onDelete,
}: {
  rule: FilterRule;
  index: number;
  total: number;
  isAdmin: boolean;
  onMove: (delta: -1 | 1) => void;
  onToggle: (rule: FilterRule) => void;
  onToggleLastMatch: (rule: FilterRule) => void;
  onEdit: (rule: FilterRule) => void;
  onDelete: (id: number) => void;
}) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({
    id: rule.id,
    disabled: !isAdmin,
  });

  const style = {
    transform: CSS.Transform.toString(transform),
    transition,
  };

  return (
    <tr
      ref={setNodeRef}
      style={style}
      className={`${rule.enabled ? "" : "opacity-50"} ${
        isDragging ? "bg-sky-500/10 shadow-md" : ""
      }`}
    >
      <td className="px-2 py-3 whitespace-nowrap">
        {isAdmin && (
          <div className="inline-flex items-center gap-0.5">
            <button
              type="button"
              {...attributes}
              {...listeners}
              title="Drag to reorder rule evaluation"
              aria-label={`Drag rule ${rule.name}`}
              className="cursor-grab active:cursor-grabbing touch-none text-slate-400 hover:text-slate-200 p-1.5"
            >
              <GripVertical className="h-4 w-4" />
            </button>
            <div className="flex flex-col">
              <button
                type="button"
                disabled={index === 0}
                onClick={() => onMove(-1)}
                title="Move rule up"
                aria-label={`Move ${rule.name} up`}
                className="text-slate-400 hover:text-sky-400 disabled:opacity-25 p-0.5 leading-none"
              >
                <ChevronUp className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                disabled={index >= total - 1}
                onClick={() => onMove(1)}
                title="Move rule down"
                aria-label={`Move ${rule.name} down`}
                className="text-slate-400 hover:text-sky-400 disabled:opacity-25 p-0.5 leading-none"
              >
                <ChevronDown className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </td>
      <td className="px-3 py-3 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
        {index + 1}
      </td>
      <td className="px-3 py-3">
        <div className="font-medium text-sm">{rule.name}</div>
        {rule.description && (
          <div className="text-xs text-slate-400 truncate max-w-xs">{rule.description}</div>
        )}
      </td>
      <td className="px-3 py-3 whitespace-nowrap">
        <ActionBadge action={rule.action} />
      </td>
      <td className="px-3 py-3 whitespace-nowrap">
        {rule.action === "log_only" ? (
          <span className="text-xs text-slate-400">Continue</span>
        ) : (
          <label
            title="When checked, continue evaluating lower rules and apply this match only if no later rule matches (OPNsense style)."
            className="inline-flex items-center gap-1.5 text-xs cursor-pointer"
          >
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={rule.last_match}
              onChange={() => onToggleLastMatch(rule)}
              className="rounded border-slate-400"
            />
            <span
              className={
                rule.last_match
                  ? "text-amber-600 dark:text-amber-300 font-medium"
                  : "text-slate-500 dark:text-slate-400"
              }
            >
              {rule.last_match ? "Last match" : "First match"}
            </span>
          </label>
        )}
      </td>
      <td className="px-3 py-3 font-mono text-xs whitespace-nowrap">
        <span>{rule.source_interfaces.length ? rule.source_interfaces.join(",") : "*"}</span>
        <span className="mx-1.5 text-slate-400">→</span>
        <span>{rule.target_interfaces.length ? rule.target_interfaces.join(",") : "*"}</span>
      </td>
      <td className="px-3 py-3 font-mono text-xs">
        <div>
          {rule.service_types.length ? rule.service_types.join(", ") : "Any service"}
        </div>
        {(rule.source_cidrs.length > 0 || rule.instance_pattern || rule.hostname_pattern) && (
          <div className="text-[11px] text-slate-400">
            {[
              rule.source_cidrs.join(","),
              rule.instance_pattern && `inst:${rule.instance_pattern}`,
              rule.hostname_pattern && `host:${rule.hostname_pattern}`,
            ]
              .filter(Boolean)
              .join(" · ")}
          </div>
        )}
      </td>
      <td className="px-3 py-3 text-xs whitespace-nowrap">
        <div className="font-mono font-semibold">{rule.hit_count}</div>
        <div className="text-[11px] text-slate-400">{formatDateTime(rule.last_hit_at)}</div>
      </td>
      <td className="px-3 py-3 text-right whitespace-nowrap">
        <div className="inline-flex items-center gap-2">
          <input
            type="checkbox"
            disabled={!isAdmin}
            checked={rule.enabled}
            onChange={() => onToggle(rule)}
            title="Enable or disable rule"
          />
          {isAdmin && (
            <>
              <button
                type="button"
                onClick={() => onEdit(rule)}
                className="p-1 text-slate-400 hover:text-sky-400"
                title="Edit rule"
              >
                <Pencil className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => onDelete(rule.id)}
                className="p-1 text-slate-400 hover:text-rose-400"
                title="Delete rule"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </>
          )}
        </div>
      </td>
    </tr>
  );
}

export function RulesPage() {
  const { isAdmin } = useAuth();
  const qc = useQueryClient();
  const location = useLocation();
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 5 } }),
    useSensor(TouchSensor, { activationConstraint: { delay: 150, tolerance: 5 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
  );

  const [modalOpen, setModalOpen] = useState(false);
  const [modalInitial, setModalInitial] = useState<
    (Partial<RulePayload> & { id?: number }) | undefined
  >(undefined);
  const [error, setError] = useState<string | null>(null);

  const rulesQ = useQuery({ queryKey: ["rules"], queryFn: api.listRules });
  const presetsQ = useQuery({ queryKey: ["rule-presets"], queryFn: api.getRulePresets });
  const settingsQ = useQuery({ queryKey: ["filter-settings"], queryFn: api.getFilterSettings });
  const interfacesQ = useQuery({ queryKey: ["mdns-interfaces"], queryFn: api.listInterfaces });
  const liveSvcsQ = useQuery({
    queryKey: ["mdns-live-types"],
    queryFn: () => api.listLiveServices({ status: "all" }),
  });

  useEffect(() => {
    const state = location.state as { prefillRule?: Partial<RulePayload> } | null;
    if (state?.prefillRule) {
      setModalInitial(state.prefillRule);
      setModalOpen(true);
    }
  }, [location.state]);

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ["rules"] });
    void qc.invalidateQueries({ queryKey: ["filter-settings"] });
    void qc.invalidateQueries({ queryKey: ["mdns-status"] });
  };

  const settingsMut = useMutation({
    mutationFn: (payload: { filter_mode: FilterMode; default_policy: DefaultPolicy }) =>
      api.updateFilterSettings({ ...payload, sync_avahi_config: true }),
    onSuccess: invalidateAll,
    onError: (err: Error) => setError(err.message),
  });

  const handleSaveRule = async (payload: RulePayload, ruleId?: number) => {
    if (ruleId) {
      await api.updateRule(ruleId, payload);
    } else {
      await api.createRule(payload);
    }
    invalidateAll();
  };

  const handleToggleRule = async (rule: FilterRule) => {
    await api.updateRule(rule.id, ruleToPayload(rule, { enabled: !rule.enabled }));
    invalidateAll();
  };

  const handleToggleLastMatch = async (rule: FilterRule) => {
    await api.updateRule(rule.id, ruleToPayload(rule, { last_match: !rule.last_match }));
    invalidateAll();
  };

  const commitReorder = async (reordered: FilterRule[]) => {
    const previous = rulesQ.data;
    qc.setQueryData<FilterRule[]>(["rules"], reordered);
    try {
      const saved = await api.reorderRules(reordered.map((r) => r.id));
      qc.setQueryData<FilterRule[]>(["rules"], saved);
      void qc.invalidateQueries({ queryKey: ["filter-settings"] });
      void qc.invalidateQueries({ queryKey: ["mdns-status"] });
    } catch (err) {
      qc.setQueryData(["rules"], previous);
      setError(err instanceof Error ? err.message : "Failed to reorder rules");
    }
  };

  const handleDragEnd = async (event: DragEndEvent) => {
    const { active, over } = event;
    if (!over || active.id === over.id || !rulesQ.data) return;
    const oldIdx = rulesQ.data.findIndex((r) => r.id === active.id);
    const newIdx = rulesQ.data.findIndex((r) => r.id === over.id);
    if (oldIdx < 0 || newIdx < 0) return;
    await commitReorder(arrayMove(rulesQ.data, oldIdx, newIdx));
  };

  const moveRule = async (index: number, delta: -1 | 1) => {
    if (!rulesQ.data) return;
    const targetIdx = index + delta;
    if (targetIdx < 0 || targetIdx >= rulesQ.data.length) return;
    await commitReorder(arrayMove(rulesQ.data, index, targetIdx));
  };

  const rules = rulesQ.data || [];
  const filterSettings = settingsQ.data;
  const discoveredServices = Array.from(
    new Set((liveSvcsQ.data || []).map((s) => s.service_type))
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">mDNS Filtering & Rules</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Ordered allow, block, and audit rules across Proxmox LXC VLAN interfaces
          </p>
        </div>

        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            {(presetsQ.data || []).length > 0 && (
              <select
                defaultValue=""
                onChange={(e) => {
                  const preset = (presetsQ.data || []).find((p) => p.id === e.target.value);
                  if (!preset) return;
                  const { id: _presetId, ...presetFields } = preset;
                  void _presetId;
                  setModalInitial({
                    ...presetFields,
                    enabled: true,
                    last_match: presetFields.last_match ?? false,
                  });
                  setModalOpen(true);
                  e.target.value = "";
                }}
                className="w-full sm:w-auto max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium"
              >
                <option value="" disabled>
                  + From Preset...
                </option>
                {(presetsQ.data || []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              onClick={() => {
                setModalInitial(undefined);
                setModalOpen(true);
              }}
              className="w-full sm:w-auto justify-center inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-4 py-2 text-sm font-medium"
            >
              <Plus className="h-4 w-4" />
              New Rule
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-400">
          {error}
        </div>
      )}

      {/* Mode & Default Policy Bar */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="min-w-0">
            <div className="text-xs text-slate-500 dark:text-slate-400 mb-1">
              Filtering & Reflection Mode
            </div>
            <select
              disabled={!isAdmin || settingsMut.isPending}
              value={filterSettings?.filter_mode || "policy_reflector"}
              onChange={(e) =>
                settingsMut.mutate({
                  filter_mode: e.target.value as FilterMode,
                  default_policy: filterSettings?.default_policy || "allow",
                })
              }
              className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-medium"
            >
              <option value="policy_reflector">
                Policy Reflector Engine (Full Rules & Block History)
              </option>
              <option value="native_avahi">
                Native Avahi Reflector (reflect-filters passthrough)
              </option>
            </select>
          </div>

          <div className="min-w-0">
            <div className="text-xs text-slate-500 dark:text-slate-400 mb-1">
              Default Fallback Policy (when a Repeater matches)
            </div>
            <select
              disabled={!isAdmin || settingsMut.isPending}
              value={filterSettings?.default_policy || "allow"}
              onChange={(e) =>
                settingsMut.mutate({
                  filter_mode: filterSettings?.filter_mode || "policy_reflector",
                  default_policy: e.target.value as DefaultPolicy,
                })
              }
              className="w-full max-w-full min-w-0 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-medium"
            >
              <option value="allow">ALLOW unmatched traffic on configured repeaters</option>
              <option value="block">BLOCK unmatched traffic (Zero-Trust)</option>
            </select>
          </div>
        </div>

        <div className="text-xs text-slate-500 dark:text-slate-400 flex items-start gap-1.5">
          <Sparkles className="h-4 w-4 shrink-0 mt-0.5 text-sky-500" />
          <span>
            Traffic only crosses interfaces linked by an active Repeater. Drag rows to set
            top-to-bottom evaluation order — rules apply on first match unless marked Last match
            (OPNsense style).
          </span>
        </div>
      </div>

      <RepeaterManager interfaces={interfacesQ.data || []} />

      {filterSettings?.filter_mode === "native_avahi" &&
        filterSettings.native_warnings.length > 0 && (
          <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-800 dark:text-amber-200 space-y-1">
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle className="h-4 w-4" />
              Native Avahi Reflector Limitations Active
            </div>
            <ul className="list-disc pl-5 space-y-0.5">
              {filterSettings.native_warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          </div>
        )}

      {/* Priority Rule Chain Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <DndContext
          sensors={sensors}
          collisionDetection={closestCenter}
          onDragEnd={(e) => void handleDragEnd(e)}
        >
          <table className="w-full min-w-[840px] text-sm text-left">
            <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-2 py-3 w-14" />
                <th className="px-3 py-3">#</th>
                <th className="px-3 py-3">Rule</th>
                <th className="px-3 py-3">Action</th>
                <th className="px-3 py-3">Match</th>
                <th className="px-3 py-3">Interfaces</th>
                <th className="px-3 py-3">Match Criteria</th>
                <th className="px-3 py-3">Hits</th>
                <th className="px-3 py-3 text-right">Controls</th>
              </tr>
            </thead>
            <SortableContext
              items={rules.map((r) => r.id)}
              strategy={verticalListSortingStrategy}
            >
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {rules.map((rule, idx) => (
                  <SortableRuleRow
                    key={rule.id}
                    rule={rule}
                    index={idx}
                    total={rules.length}
                    isAdmin={isAdmin}
                    onMove={(delta) => void moveRule(idx, delta)}
                    onToggle={(r) => void handleToggleRule(r)}
                    onToggleLastMatch={(r) => void handleToggleLastMatch(r)}
                    onEdit={(r) => {
                      setModalInitial(r);
                      setModalOpen(true);
                    }}
                    onDelete={async (id) => {
                      await api.deleteRule(id);
                      invalidateAll();
                    }}
                  />
                ))}
                {/* Final immutable Default Policy row */}
                <tr className="bg-slate-50 dark:bg-slate-950/60">
                  <td className="px-2 py-3" />
                  <td className="px-3 py-3 font-mono text-xs text-slate-400">∞</td>
                  <td className="px-3 py-3 font-medium text-slate-500 dark:text-slate-400">
                    Default Policy (Fallback)
                  </td>
                  <td className="px-3 py-3">
                    <ActionBadge action={filterSettings?.default_policy || "allow"} />
                  </td>
                  <td className="px-3 py-3 text-xs text-slate-400">Fallback</td>
                  <td className="px-3 py-3 font-mono text-xs text-slate-400">* → *</td>
                  <td className="px-3 py-3 text-xs text-slate-400">
                    Applies when no enabled rule above matches
                  </td>
                  <td colSpan={2} className="px-3 py-3 text-right text-xs text-slate-400">
                    Configured above
                  </td>
                </tr>
              </tbody>
            </SortableContext>
          </table>
        </DndContext>
      </div>

      <RuleSimulator interfaces={interfacesQ.data || []} />

      <RuleModal
        open={modalOpen}
        initial={modalInitial}
        interfaces={interfacesQ.data || []}
        discoveredServices={discoveredServices}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveRule}
      />
    </div>
  );
}
