import React, {
  Suspense,
  useCallback,
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { Outlet, useNavigate } from "react-router-dom";
import {
  AlertCircle,
  Lock,
  LogOut,
  Menu,
  Palette,
  User as UserIcon,
  X,
} from "lucide-react";
import { useAuth } from "../../../context/AuthContext";
import { useToast } from "../../context/ToastContext";
import { useSSE } from "../../hooks/useSSE";
import { apiRequest } from "../../lib/api-client";
import { Logo } from "../Logo";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Input } from "../ui/Input";
import { Modal } from "../ui/Modal";
import { AppearanceModal } from "./AppearanceModal";
import { Sidebar } from "./Sidebar";

interface ReadyResponse {
  status: string;
  version?: string;
  timestamp: number;
}

export const AppLayout: React.FC = () => {
  const navigate = useNavigate();
  const { user, config, logout, changePassword } = useAuth();
  const toast = useToast();
  const sseConnected = useSSE({});

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [serverOnline, setServerOnline] = useState<boolean | null>(null);
  const [serverVersion, setServerVersion] = useState<string | null>(null);

  // Account & Password Modal state
  const [accountModalOpen, setAccountModalOpen] = useState(false);
  const [accountUsername, setAccountUsername] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwSaving, setPwSaving] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);

  const checkHealth = useCallback(async () => {
    try {
      const res = await apiRequest<ReadyResponse>("/health/ready");
      setServerOnline(res.status === "ok");
      if (res.version) setServerVersion(res.version);
    } catch {
      setServerOnline(false);
    }
  }, []);

  useEffect(() => {
    void checkHealth();
    const timer = window.setInterval(() => {
      void checkHealth();
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [checkHealth]);

  const openAccountModal = () => {
    setUserMenuOpen(false);
    setAccountUsername(user?.username ?? "");
    setCurrentPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setPwError(null);
    setAccountModalOpen(true);
  };

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      setPwError("New passwords do not match");
      return;
    }
    setPwSaving(true);
    setPwError(null);
    try {
      await changePassword({
        username: accountUsername.trim() || undefined,
        currentPassword: user?.hasPassword ? currentPassword : undefined,
        newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setAccountModalOpen(false);
      toast.success(
        "Credentials updated",
        "Your account username and password have been saved.",
      );
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to update password";
      setPwError(msg);
      toast.error("Update failed", msg);
    } finally {
      setPwSaving(false);
    }
  };

  const avatarChar =
    user?.username?.charAt(0) || user?.name?.charAt(0) || "A";

  return (
    <div className="fixed inset-0 flex flex-col overflow-hidden bg-canvas text-content-primary">
      {/* Top Navigation Bar */}
      <header className="z-40 flex h-18 w-full shrink-0 items-center justify-between border-b border-border-default bg-canvas/95 px-4 backdrop-blur-md sm:px-6">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          <button
            type="button"
            onClick={() => setMobileNavOpen((open) => !open)}
            className="rounded-full p-2 text-content-secondary transition-colors hover:bg-surface-hover hover:text-content-primary cursor-pointer md:hidden"
            aria-label={mobileNavOpen ? "Close menu" : "Open menu"}
          >
            {mobileNavOpen ? (
              <X className="h-5 w-5" />
            ) : (
              <Menu className="h-5 w-5" />
            )}
          </button>

          <button
            type="button"
            onClick={() => navigate("/dashboard")}
            className="flex items-center gap-2 cursor-pointer hover:opacity-85 transition-opacity"
          >
            <Logo size={30} showText={true} compactOnMobile={true} />
          </button>
        </div>

        {/* User Avatar & Dropdown */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setUserMenuOpen((o) => !o)}
            className="h-9 w-9 rounded-full bg-accent text-accent-foreground font-semibold text-sm flex items-center justify-center cursor-pointer hover:opacity-90 transition-opacity uppercase shadow-xs"
            title="Account menu"
            aria-label="Account menu"
          >
            {avatarChar}
          </button>

          {userMenuOpen && (
            <>
              <div
                className="fixed inset-0 z-30"
                onClick={() => setUserMenuOpen(false)}
              />
              <div className="absolute right-0 mt-2.5 w-64 rounded-3xl border border-border-default bg-elevated shadow-2xl z-40 p-2 text-sm">
                <div className="px-3.5 py-3 mb-1 rounded-2xl bg-surface">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-semibold text-content-primary truncate">
                      {user?.name || "Admin"}
                    </p>
                    <Badge variant="accent" className="capitalize">
                      {user?.role}
                    </Badge>
                  </div>
                  <p className="text-xs text-content-muted truncate mt-0.5">
                    {user?.username
                      ? `@${user.username}`
                      : user?.email || user?.sub || "Account"}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={openAccountModal}
                  className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-medium text-content-secondary hover:text-content-primary hover:bg-surface-hover transition-colors cursor-pointer"
                >
                  <Lock className="h-4 w-4" />
                  <span>Account &amp; Password</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    setAppearanceOpen(true);
                  }}
                  className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-medium text-content-secondary hover:text-content-primary hover:bg-surface-hover transition-colors cursor-pointer"
                >
                  <Palette className="h-4 w-4" />
                  <span>Appearance &amp; Theme</span>
                </button>

                <div className="my-1.5 border-t border-border-subtle" />

                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    void logout();
                  }}
                  className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-medium text-danger hover:bg-danger-subtle transition-colors cursor-pointer"
                >
                  <LogOut className="h-4 w-4" />
                  <span>Sign out</span>
                </button>
              </div>
            </>
          )}
        </div>
      </header>

      {/* Body Below Navbar */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        {mobileNavOpen && (
          <button
            type="button"
            aria-label="Close navigation"
            onClick={() => setMobileNavOpen(false)}
            className="fixed inset-0 top-18 z-30 bg-overlay backdrop-blur-sm md:hidden"
          />
        )}

        <Sidebar
          mobileOpen={mobileNavOpen}
          onNavigate={() => setMobileNavOpen(false)}
          sseConnected={sseConnected}
          serverOnline={serverOnline}
          serverVersion={serverVersion}
          oidcEnabled={Boolean(config?.oidcEnabled)}
        />

        <main className="flex h-full min-w-0 flex-1 flex-col overflow-hidden">
          <div className="flex-1 overflow-y-auto">
            <Suspense
              fallback={
                <div className="flex h-full min-h-[240px] items-center justify-center p-8">
                  <div className="h-8 w-8 rounded-full border-2 border-accent border-t-transparent animate-spin" />
                </div>
              }
            >
              <Outlet />
            </Suspense>
          </div>
        </main>
      </div>

      {/* Account & Password Modal */}
      <Modal
        isOpen={accountModalOpen}
        title="Account & Password"
        description="Manage your local username and password for signing in to PrivateMCP."
        onClose={() => setAccountModalOpen(false)}
        maxWidth="md"
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-border-subtle bg-surface px-4 py-3 text-xs">
            <div className="min-w-0">
              <div className="font-semibold text-content-primary">
                {user?.name}
              </div>
              <div className="truncate text-[11px] text-content-muted">
                {user?.email || user?.sub}
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge variant="accent">{user?.role}</Badge>
              <Badge variant={user?.hasPassword ? "success" : "default"}>
                {user?.hasPassword ? "Password Set" : "SSO Only"}
              </Badge>
            </div>
          </div>

          {pwError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{pwError}</span>
            </div>
          )}

          <form onSubmit={handlePasswordSubmit} className="space-y-3.5">
            <Input
              label="Username"
              value={accountUsername}
              onChange={(e) => setAccountUsername(e.target.value)}
              placeholder="admin"
              autoComplete="username"
              leftIcon={<UserIcon className="h-4 w-4" />}
            />

            {user?.hasPassword && (
              <Input
                label="Current Password"
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                autoComplete="current-password"
                leftIcon={<Lock className="h-4 w-4" />}
                required
              />
            )}

            <Input
              label={
                user?.hasPassword
                  ? "New Password (min. 8 characters)"
                  : "Set Local Password (min. 8 characters)"
              }
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
              leftIcon={<Lock className="h-4 w-4" />}
              minLength={8}
              required
            />

            <Input
              label="Confirm New Password"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              autoComplete="new-password"
              leftIcon={<Lock className="h-4 w-4" />}
              minLength={8}
              required
            />

            <div className="flex justify-end gap-2 border-t border-border-subtle pt-4">
              <Button
                type="button"
                variant="ghost"
                onClick={() => setAccountModalOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" isLoading={pwSaving}>
                {user?.hasPassword ? "Update Password" : "Save Local Password"}
              </Button>
            </div>
          </form>
        </div>
      </Modal>

      <AppearanceModal
        isOpen={appearanceOpen}
        onClose={() => setAppearanceOpen(false)}
      />
    </div>
  );
};
