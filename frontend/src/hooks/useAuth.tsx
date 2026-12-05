import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, setCsrfToken } from "../api/client";
import type { AuthStatus, User } from "../api/types";

interface AuthContextValue {
  loading: boolean;
  status: AuthStatus | null;
  user: User | null;
  isAdmin: boolean;
  refresh: () => Promise<void>;
  login: (username: string, password: string) => Promise<void>;
  setup: (payload: {
    bootstrap_token: string;
    username: string;
    password: string;
    email?: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [user, setUser] = useState<User | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const authStatus = await api.getAuthStatus();
      setStatus(authStatus);
      if (authStatus.setup_required) {
        setUser(null);
        setCsrfToken(null);
        return;
      }
      try {
        const me = await api.getMe();
        setUser(me.user);
        setCsrfToken(me.csrf_token);
      } catch {
        setUser(null);
        setCsrfToken(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const login = async (username: string, password: string) => {
    const res = await api.login({ username, password });
    setUser(res.user);
    setCsrfToken(res.csrf_token);
    const authStatus = await api.getAuthStatus();
    setStatus(authStatus);
  };

  const setup = async (payload: {
    bootstrap_token: string;
    username: string;
    password: string;
    email?: string;
  }) => {
    const res = await api.setup(payload);
    setUser(res.user);
    setCsrfToken(res.csrf_token);
    const authStatus = await api.getAuthStatus();
    setStatus(authStatus);
  };

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setCsrfToken(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        loading,
        status,
        user,
        isAdmin: user?.role === "admin",
        refresh,
        login,
        setup,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
