import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Key, Lock, Radio } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

export function LoginPage() {
  const { status, login } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const oidcError = searchParams.get("oidc_error");

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const showLocal = status?.local_login_enabled !== false;
  const showOidc = Boolean(status?.oidc_enabled);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await login(username.trim(), password);
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-dvh flex items-center justify-center bg-slate-950 text-slate-100 p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 sm:p-8 shadow-2xl space-y-6">
        <div className="flex items-center gap-3">
          <div className="h-11 w-11 rounded-xl bg-sky-600 flex items-center justify-center text-white">
            <Radio className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold">ZeroGate</h1>
            <p className="text-xs text-slate-400">
              Sign in to manage mDNS repeaters & firewall rules
            </p>
          </div>
        </div>

        {(error || oidcError) && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-300">
            {error || oidcError}
          </div>
        )}

        {showOidc && (
          <a
            href="/api/v1/auth/oidc/login"
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-sky-500/40 bg-sky-600/20 hover:bg-sky-600/30 text-sky-200 py-2.5 text-sm font-semibold transition-colors"
          >
            <Key className="h-4 w-4" />
            Sign in with {status?.oidc_display_name || "OIDC SSO"}
          </a>
        )}

        {showOidc && showLocal && (
          <div className="relative flex py-1 items-center">
            <div className="flex-grow border-t border-slate-800" />
            <span className="shrink mx-3 text-xs uppercase text-slate-500">
              or local password
            </span>
            <div className="flex-grow border-t border-slate-800" />
          </div>
        )}

        {showLocal && (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Username
              </label>
              <input
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Password
              </label>
              <input
                required
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white py-2.5 text-sm font-semibold disabled:opacity-50"
            >
              <Lock className="h-4 w-4" />
              {submitting ? "Signing in..." : "Sign In"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
