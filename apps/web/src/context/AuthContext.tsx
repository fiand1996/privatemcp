import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import type { AuthConfigInfo, UserProfile } from "@repo/contracts";
import { apiRequest } from "../common/lib/api-client";

interface SetupAdminPayload {
  username: string;
  name: string;
  email?: string;
  password: string;
}

interface ChangePasswordPayload {
  username?: string;
  currentPassword?: string;
  newPassword: string;
}

interface AuthContextValue {
  user: UserProfile | null;
  config: AuthConfigInfo | null;
  loading: boolean;
  refreshUser: () => Promise<void>;
  setupAdmin: (payload: SetupAdminPayload) => Promise<void>;
  loginWithPassword: (identifier: string, password: string) => Promise<void>;
  changePassword: (payload: ChangePasswordPayload) => Promise<void>;
  startOidcLogin: (returnTo?: string) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [config, setConfig] = useState<AuthConfigInfo | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const [cfg, me] = await Promise.all([
        apiRequest<AuthConfigInfo>("/auth/config"),
        apiRequest<{ user: UserProfile }>("/auth/me").catch(() => null),
      ]);
      setConfig(cfg);
      setUser(me?.user ?? null);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const setupAdmin = useCallback(async (payload: SetupAdminPayload) => {
    const res = await apiRequest<{ user: UserProfile }>("/auth/setup", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setUser(res.user);
    setConfig((prev) => (prev ? { ...prev, setupRequired: false } : prev));
  }, []);

  const loginWithPassword = useCallback(
    async (identifier: string, password: string) => {
      const res = await apiRequest<{ user: UserProfile }>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ identifier, password }),
      });
      setUser(res.user);
    },
    [],
  );

  const changePassword = useCallback(async (payload: ChangePasswordPayload) => {
    const res = await apiRequest<{ user: UserProfile }>(
      "/auth/change-password",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
    setUser(res.user);
  }, []);

  const startOidcLogin = useCallback((returnTo = "/dashboard") => {
    window.location.href = `/api/v1/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`;
  }, []);

  const logout = useCallback(async () => {
    await apiRequest("/auth/logout", { method: "POST" });
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        config,
        loading,
        refreshUser,
        setupAdmin,
        loginWithPassword,
        changePassword,
        startOidcLogin,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
