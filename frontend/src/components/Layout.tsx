import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  History,
  LogOut,
  Menu,
  Moon,
  Radio,
  Settings,
  Shield,
  Sun,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../hooks/useAuth";
import { useTheme } from "../hooks/useTheme";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: Activity, end: true },
  { to: "/mdns", label: "mDNS & Avahi", icon: Radio, end: false },
  { to: "/rules", label: "Filter Rules", icon: Shield, end: false },
  { to: "/rule-history", label: "Rule History", icon: History, end: false },
  { to: "/settings", label: "Settings", icon: Settings, end: false },
];

export function Layout() {
  const { user, logout } = useAuth();
  const { theme, toggle } = useTheme();
  const [mobileOpen, setMobileOpen] = useState(false);

  const { data: status } = useQuery({
    queryKey: ["mdns-status"],
    queryFn: api.getMdnsStatus,
    refetchInterval: 10000,
  });

  useEffect(() => {
    if (!mobileOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [mobileOpen]);

  const navContent = (
    <div className="flex min-h-full flex-col justify-between gap-6 p-4">
      <div>
        <div className="flex items-center gap-2.5 px-2 pr-10 lg:pr-2 pb-6">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-600 text-white shadow-sm">
            <Radio className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight">ZeroGate</div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              mDNS Repeater Firewall
            </div>
          </div>
        </div>

        <nav className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-sky-600/15 text-sky-700 dark:bg-sky-500/20 dark:text-sky-300"
                      : "text-slate-600 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-slate-800/70"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </NavLink>
            );
          })}
        </nav>
      </div>

      <div className="space-y-3 border-t border-slate-200 dark:border-slate-800 pt-4">
        <div className="rounded-lg bg-slate-100 dark:bg-slate-900 p-3 text-xs space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-slate-500 dark:text-slate-400">Avahi Daemon</span>
            <span className="inline-flex items-center gap-1.5 font-medium">
              <span
                className={`h-2 w-2 rounded-full ${
                  status?.daemon.active ? "bg-emerald-500" : "bg-rose-500"
                }`}
              />
              {status?.daemon.active ? "Active" : status?.daemon.active_state || "—"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-500 dark:text-slate-400">Filter Mode</span>
            <span className="font-mono text-[11px] text-sky-600 dark:text-sky-400">
              {status?.reflector.filter_mode === "native_avahi" ? "Native" : "Policy Engine"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-500 dark:text-slate-400">Repeaters</span>
            <span
              className={`font-mono text-[11px] ${
                (status?.reflector.active_repeaters_count ?? 0) > 0
                  ? "text-emerald-600 dark:text-emerald-400"
                  : "text-amber-600 dark:text-amber-400"
              }`}
            >
              {(status?.reflector.active_repeaters_count ?? 0) > 0
                ? `${status?.reflector.active_repeaters_count} active`
                : "0 active (Disabled)"}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 px-1">
          <div className="min-w-0">
            <div className="truncate text-sm font-medium">{user?.username}</div>
            <div className="text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {user?.role} · {user?.auth_source}
            </div>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={toggle}
              title="Toggle theme"
              className="rounded-lg p-2 text-slate-500 hover:bg-slate-200 dark:text-slate-400 dark:hover:bg-slate-800"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button
              type="button"
              onClick={() => void logout()}
              title="Sign out"
              className="rounded-lg p-2 text-slate-500 hover:bg-rose-500/10 hover:text-rose-600 dark:text-slate-400 dark:hover:text-rose-400"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-dvh flex overflow-x-clip bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      <aside className="hidden lg:block w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60">
        <div className="sticky top-0 h-dvh overflow-y-auto">{navContent}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/50"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-72 max-w-[85vw] bg-white dark:bg-slate-900 h-full overflow-y-auto overscroll-contain border-r border-slate-200 dark:border-slate-800">
            <button
              type="button"
              aria-label="Close navigation"
              onClick={() => setMobileOpen(false)}
              className="absolute top-3 right-3 p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="h-5 w-5" />
            </button>
            {navContent}
          </aside>
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="lg:hidden sticky top-0 z-30 flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur">
          <button
            type="button"
            aria-label="Open navigation"
            onClick={() => setMobileOpen(true)}
            className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700"
          >
            <Menu className="h-5 w-5" />
          </button>
          <span className="font-semibold text-sm">ZeroGate</span>
          <button
            type="button"
            aria-label="Toggle theme"
            onClick={toggle}
            className="p-1.5"
          >
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </header>

        <main className="flex-1 p-3.5 sm:p-6 lg:p-8 max-w-7xl w-full min-w-0 mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
