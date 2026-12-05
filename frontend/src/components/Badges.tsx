import { CheckCircle2, Eye, ShieldAlert } from "lucide-react";

export function ActionBadge({ action }: { action: string }) {
  const norm = action.toLowerCase();
  if (norm === "allowed" || norm === "allow") {
    return (
      <span className="inline-flex shrink-0 whitespace-nowrap items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">
        <CheckCircle2 className="h-3.5 w-3.5" />
        {norm === "allow" ? "ALLOW" : "ALLOWED"}
      </span>
    );
  }
  if (norm === "blocked" || norm === "block") {
    return (
      <span className="inline-flex shrink-0 whitespace-nowrap items-center gap-1 rounded-full bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-700 dark:text-rose-300 border border-rose-500/30">
        <ShieldAlert className="h-3.5 w-3.5" />
        {norm === "block" ? "BLOCK" : "BLOCKED"}
      </span>
    );
  }
  return (
    <span className="inline-flex shrink-0 whitespace-nowrap items-center gap-1 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-700 dark:text-amber-300 border border-amber-500/30">
      <Eye className="h-3.5 w-3.5" />
      {norm === "log_only" ? "LOG ONLY" : "LOGGED"}
    </span>
  );
}

export function RepeatBadge({ count }: { count: number }) {
  if (count <= 1) return null;
  return (
    <span className="inline-flex shrink-0 whitespace-nowrap items-center rounded bg-slate-200 dark:bg-slate-800 px-1.5 py-0.5 text-xs font-mono font-semibold text-slate-700 dark:text-slate-300">
      ×{count}
    </span>
  );
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || seconds < 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${seconds % 60}s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
