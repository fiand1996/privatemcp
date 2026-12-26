import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  Moon,
  ShieldCheck,
  Sun,
  User as UserIcon,
} from "lucide-react";
import { Logo } from "../../common/components/Logo";
import { useAuth } from "../../context/AuthContext";
import { useAppearance } from "../../common/context/AppearanceContext";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { Heading } from "../../common/components/ui/Heading";
import { Input } from "../../common/components/ui/Input";
import { Skeleton } from "../../common/components/ui/Skeleton";

export function LoginView() {
  const {
    config,
    loading: authLoading,
    setupAdmin,
    loginWithPassword,
    startOidcLogin,
  } = useAuth();
  const { effectiveTheme, toggleTheme } = useAppearance();
  const toast = useToast();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const returnTo = searchParams.get("returnTo") || "/dashboard";
  const authError = searchParams.get("error");

  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [setupUsername, setSetupUsername] = useState("admin");
  const [setupName, setSetupName] = useState("Administrator");
  const [setupEmail, setSetupEmail] = useState("");
  const [setupPassword, setSetupPassword] = useState("");
  const [setupConfirm, setSetupConfirm] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [ssoLoading, setSsoLoading] = useState(false);
  const [error, setError] = useState<string | null>(authError);

  const isSetup = Boolean(config?.setupRequired);

  const handlePasswordLogin = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await loginWithPassword(identifier.trim(), password);
      toast.success("Welcome back", `Signed in as ${identifier.trim()}`);
      navigate(returnTo, { replace: true });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Sign in failed";
      setError(msg);
      toast.error("Authentication failed", msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handleSetupAdmin = async (e: FormEvent) => {
    e.preventDefault();
    if (setupPassword !== setupConfirm) {
      setError("Passwords do not match");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await setupAdmin({
        username: setupUsername.trim(),
        name: setupName.trim(),
        email: setupEmail.trim() || undefined,
        password: setupPassword,
      });
      toast.success(
        "Administrator created",
        `Welcome to PrivateMCP, ${setupUsername.trim()}!`,
      );
      navigate(returnTo, { replace: true });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Admin setup failed";
      setError(msg);
      toast.error("Setup failed", msg);
    } finally {
      setSubmitting(false);
    }
  };

  const passwordToggle = (
    <button
      type="button"
      onClick={() => setShowPassword((prev) => !prev)}
      aria-label={showPassword ? "Hide password" : "Show password"}
      className="cursor-pointer rounded-lg p-1 text-content-muted transition-colors hover:bg-surface-hover hover:text-content-primary"
    >
      {showPassword ? (
        <EyeOff className="h-4 w-4" />
      ) : (
        <Eye className="h-4 w-4" />
      )}
    </button>
  );

  return (
    <div className="auth-backdrop relative flex h-full w-full flex-col items-center justify-center overflow-y-auto bg-canvas p-4 sm:p-6">
      <button
        type="button"
        onClick={toggleTheme}
        aria-label="Toggle color theme"
        className="fixed right-5 top-5 z-20 flex h-9 w-9 items-center justify-center rounded-full border border-border-default bg-surface text-content-secondary transition-colors hover:bg-surface-hover hover:text-content-primary cursor-pointer"
      >
        {effectiveTheme === "dark" ? (
          <Sun className="h-4 w-4" />
        ) : (
          <Moon className="h-4 w-4" />
        )}
      </button>

      <div className="relative w-full max-w-md space-y-5 my-auto">
        <Card
          variant="elevated"
          className="relative w-full overflow-hidden border-border-default p-7 shadow-2xl sm:p-8"
        >
          {/* Logo & Title */}
          <div className="mb-6 flex flex-col items-center text-center">
            <div className="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl border border-border-default bg-surface shadow-lg">
              <Logo size={38} showText={false} />
            </div>
            <Heading level={2} className="text-2xl tracking-tight">
              PrivateMCP
            </Heading>
            <p className="mt-1 text-xs text-content-muted">
              {isSetup ? "Initial Setup" : "Self-hosted MCP Gateway"}
            </p>
          </div>

          {authLoading && !config ? (
            <div className="space-y-4 py-2">
              <Skeleton className="h-10 w-full rounded-xl" />
              <Skeleton className="h-10 w-full rounded-xl" />
              <Skeleton className="h-11 w-full rounded-full" />
            </div>
          ) : isSetup ? (
            <>
              <div className="mb-5 flex items-start gap-2.5 rounded-2xl border border-accent-border bg-accent-subtle px-3.5 py-3 text-xs text-content-primary">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">
                      First-time initialization
                    </span>
                    <Badge variant="info" className="px-1.5 py-0 text-[10px]">
                      Admin
                    </Badge>
                  </div>
                  <p className="text-[11px] leading-relaxed text-content-secondary">
                    Create the first administrator account. Initial setup closes
                    automatically once created.
                  </p>
                </div>
              </div>

              <form onSubmit={handleSetupAdmin} className="space-y-3.5">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Input
                    id="setup-username"
                    label="Username"
                    value={setupUsername}
                    onChange={(e) => {
                      setSetupUsername(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder="admin"
                    autoComplete="username"
                    autoFocus
                    required
                  />
                  <Input
                    id="setup-name"
                    label="Display Name"
                    value={setupName}
                    onChange={(e) => setSetupName(e.target.value)}
                    placeholder="Administrator"
                    required
                  />
                </div>

                <Input
                  id="setup-email"
                  label="Email (optional — links with OIDC SSO)"
                  type="email"
                  value={setupEmail}
                  onChange={(e) => setSetupEmail(e.target.value)}
                  placeholder="admin@example.com"
                  autoComplete="email"
                  leftIcon={<Mail className="h-4 w-4" />}
                />

                <Input
                  id="setup-password"
                  label="Password (min. 8 characters)"
                  type={showPassword ? "text" : "password"}
                  value={setupPassword}
                  onChange={(e) => {
                    setSetupPassword(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="Set admin password"
                  autoComplete="new-password"
                  leftIcon={<Lock className="h-4 w-4" />}
                  rightElement={passwordToggle}
                  minLength={8}
                  required
                />

                <Input
                  id="setup-confirm"
                  label="Confirm Password"
                  type={showPassword ? "text" : "password"}
                  value={setupConfirm}
                  onChange={(e) => {
                    setSetupConfirm(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="Repeat admin password"
                  autoComplete="new-password"
                  leftIcon={<Lock className="h-4 w-4" />}
                  minLength={8}
                  required
                />

                {error && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>{error}</span>
                  </div>
                )}

                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  className="mt-2 w-full"
                  isLoading={submitting}
                >
                  Create Administrator Account
                </Button>
              </form>
            </>
          ) : (
            <form onSubmit={handlePasswordLogin} className="space-y-4">
              <Input
                id="login-identifier"
                label="Username or Email"
                value={identifier}
                onChange={(e) => {
                  setIdentifier(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="Enter username or email"
                autoComplete="username"
                autoFocus
                leftIcon={<UserIcon className="h-4 w-4" />}
                required
              />

              <Input
                id="login-password"
                label="Password"
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="Enter your password"
                autoComplete="current-password"
                leftIcon={<Lock className="h-4 w-4" />}
                rightElement={passwordToggle}
                required
              />

              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="mt-2 w-full"
                disabled={ssoLoading}
                isLoading={submitting}
              >
                Sign In
              </Button>
            </form>
          )}

          {/* Optional OIDC SSO Button */}
          {config?.oidcEnabled && (
            <div className="mt-4 space-y-3">
              <div className="flex items-center gap-3">
                <div className="flex-1 border-t border-border-subtle" />
                <span className="text-[11px] text-content-muted">or</span>
                <div className="flex-1 border-t border-border-subtle" />
              </div>

              <Button
                type="button"
                variant="outline"
                size="lg"
                className="w-full"
                disabled={submitting}
                isLoading={ssoLoading}
                onClick={() => {
                  setError(null);
                  setSsoLoading(true);
                  startOidcLogin(returnTo);
                }}
              >
                {!ssoLoading && <KeyRound className="h-4 w-4 text-accent" />}
                <span>
                  {ssoLoading
                    ? `Redirecting to ${config.oidcProviderName}...`
                    : `Continue with ${config.oidcProviderName}`}
                </span>
              </Button>
            </div>
          )}

          <div className="mt-6 flex items-center justify-center gap-1.5 border-t border-border-subtle pt-4 text-[11px] text-content-muted">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-accent" />
            <span>
              {isSetup
                ? "OAuth and API keys will be ready after setup"
                : "Self-hosted MCP Gateway"}
            </span>
          </div>
        </Card>
      </div>
    </div>
  );
}
