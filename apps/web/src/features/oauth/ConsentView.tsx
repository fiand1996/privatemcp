import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  CheckSquare,
  Lock,
  Moon,
  Server,
  ShieldAlert,
  ShieldCheck,
  Square,
  Sun,
} from "lucide-react";
import {
  McpScope,
  type OAuthConsentDecisionResponse,
  type OAuthConsentDetails,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useAuth } from "../../context/AuthContext";
import { useAppearance } from "../../common/context/AppearanceContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { Heading } from "../../common/components/ui/Heading";
import { Skeleton } from "../../common/components/ui/Skeleton";

const SCOPE_META: Record<
  McpScope,
  { label: string; description: string; risk: "info" | "warning" | "danger" }
> = {
  [McpScope.READ]: {
    label: "Read Access (mcp:read)",
    description:
      "List servers, inspect system info, list directories, and read files.",
    risk: "info",
  },
  [McpScope.WRITE]: {
    label: "Write Files (mcp:write)",
    description: "Create or overwrite files on selected servers.",
    risk: "warning",
  },
  [McpScope.EXEC]: {
    label: "Execute Shell Commands (mcp:exec)",
    description: "Run arbitrary shell commands on selected servers.",
    risk: "danger",
  },
  [McpScope.ADMIN]: {
    label: "Full Admin (mcp:admin)",
    description: "Unrestricted tool access on all selected servers.",
    risk: "danger",
  },
};

export function ConsentView() {
  const { user } = useAuth();
  const { effectiveTheme, toggleTheme } = useAppearance();
  const [searchParams] = useSearchParams();
  const consentId = searchParams.get("id") || "";

  const [details, setDetails] = useState<OAuthConsentDetails | null>(null);
  const [selectedServers, setSelectedServers] = useState<string[]>([]);
  const [selectedScopes, setSelectedScopes] = useState<McpScope[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!consentId) {
      setError("Missing consent request ID.");
      setLoading(false);
      return;
    }

    apiRequest<OAuthConsentDetails>(
      `/oauth/consent/${encodeURIComponent(consentId)}`,
    )
      .then((res) => {
        setDetails(res);
        setSelectedServers(res.servers.map((s) => s.id));
        setSelectedScopes(
          res.readonlyResource ? [McpScope.READ] : res.requestedScopes,
        );
      })
      .catch((err: unknown) => {
        setError(
          err instanceof Error ? err.message : "Failed to load consent request",
        );
      })
      .finally(() => setLoading(false));
  }, [consentId]);

  const toggleServer = (id: string) => {
    setSelectedServers((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const toggleScope = (scope: McpScope) => {
    if (details?.readonlyResource) return;
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((x) => x !== scope) : [...prev, scope],
    );
  };

  const handleDecision = async (approved: boolean) => {
    if (!details) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiRequest<OAuthConsentDecisionResponse>(
        "/oauth/consent/decision",
        {
          method: "POST",
          body: JSON.stringify({
            consentId: details.consentId,
            approved,
            scopes: selectedScopes,
            allowedServerIds: selectedServers,
          }),
        },
      );
      if (!/^https?:\/\//i.test(res.redirectTo)) {
        throw new Error("Blocked unsafe OAuth redirect URL");
      }
      window.location.href = res.redirectTo;
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "Failed to submit decision",
      );
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-backdrop relative flex h-full w-full items-center justify-center overflow-y-auto bg-canvas p-4 sm:p-6">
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

      <Card
        variant="elevated"
        className="relative z-10 my-auto w-full max-w-xl space-y-5 border-border-default p-6 shadow-2xl sm:p-7"
      >
        <div className="flex items-start gap-3.5">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-accent-border bg-accent-subtle text-accent">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div className="min-w-0">
            <Heading level={2} className="text-lg">
              Authorize MCP Client
            </Heading>
            <p className="mt-0.5 text-xs text-content-muted">
              Signed in as{" "}
              <span className="font-semibold text-content-primary">
                {user?.name}
              </span>{" "}
              ({user?.email || user?.username || user?.sub})
            </p>
          </div>
        </div>

        {loading && (
          <div className="space-y-3 py-2">
            <Skeleton className="h-24 w-full rounded-2xl" />
            <Skeleton className="h-16 w-full rounded-2xl" />
            <Skeleton className="h-16 w-full rounded-2xl" />
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {details && (
          <>
            <div className="rounded-2xl border border-border-subtle bg-surface p-4 text-xs space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-content-muted">Client Application</span>
                <span className="font-semibold text-content-primary">
                  {details.clientName}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-content-muted">Callback Host</span>
                <code className="truncate font-mono text-[11px] text-content-secondary">
                  {(() => {
                    try {
                      return new URL(details.redirectUri).host;
                    } catch {
                      return details.redirectUri;
                    }
                  })()}
                </code>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-content-muted">Target Endpoint</span>
                <div className="flex items-center gap-1.5">
                  <span className="font-medium text-content-primary">
                    {details.endpointName}
                  </span>
                  <Badge variant={details.readonlyResource ? "info" : "warning"}>
                    {details.endpointSlug &&
                    details.endpointSlug !== "mcp" &&
                    details.endpointSlug !== "mcp-readonly"
                      ? `/mcp/${details.endpointSlug}`
                      : details.readonlyResource
                        ? "/mcp-readonly"
                        : "/mcp"}
                  </Badge>
                </div>
              </div>
              {details.resource && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-content-muted">Resource URL</span>
                  <code className="truncate font-mono text-[11px] text-accent">
                    {details.resource}
                  </code>
                </div>
              )}
              {details.providerIds.length > 0 && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-content-muted">Active Providers</span>
                  <div className="flex flex-wrap justify-end gap-1">
                    {details.providerIds.map((pid) => (
                      <Badge key={pid} variant="accent">
                        {pid}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {details.requiresServers && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                    1. Select Authorized Servers ({selectedServers.length}/
                    {details.servers.length})
                  </h2>
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedServers(
                        selectedServers.length === details.servers.length
                          ? []
                          : details.servers.map((s) => s.id),
                      )
                    }
                    className="text-xs font-medium text-accent hover:underline cursor-pointer"
                  >
                    {selectedServers.length === details.servers.length
                      ? "Clear all"
                      : "Select all"}
                  </button>
                </div>

                <div className="max-h-48 space-y-1.5 overflow-y-auto rounded-2xl border border-border-default bg-canvas p-2">
                  {details.servers.length === 0 ? (
                    <div className="p-3 text-center text-xs text-content-muted">
                      No enabled servers registered yet.
                    </div>
                  ) : (
                    details.servers.map((srv) => {
                      const checked = selectedServers.includes(srv.id);
                      return (
                        <button
                          key={srv.id}
                          type="button"
                          onClick={() => toggleServer(srv.id)}
                          className={`flex w-full items-center justify-between rounded-xl border px-3 py-2.5 text-left transition-colors cursor-pointer ${
                            checked
                              ? "border-accent-border bg-accent-subtle/60"
                              : "border-border-subtle bg-surface hover:border-border-hover"
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            {checked ? (
                              <CheckSquare className="h-4 w-4 shrink-0 text-accent" />
                            ) : (
                              <Square className="h-4 w-4 shrink-0 text-content-muted" />
                            )}
                            <Server className="h-4 w-4 shrink-0 text-content-secondary" />
                            <div className="min-w-0">
                              <div className="truncate text-xs font-semibold text-content-primary">
                                {srv.name}
                              </div>
                              <div className="truncate text-[11px] text-content-muted">
                                {srv.driver.toUpperCase()} ·{" "}
                                {srv.host || "localhost"}
                              </div>
                            </div>
                          </div>
                          <Badge
                            variant={
                              srv.status === "online" ? "success" : "default"
                            }
                          >
                            {srv.status}
                          </Badge>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            )}

            <div className="space-y-2">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                {details.requiresServers ? "2." : "1."} Permissions &amp; Scopes
              </h2>
              <div className="space-y-1.5">
                {(Object.keys(SCOPE_META) as McpScope[]).map((scope) => {
                  const meta = SCOPE_META[scope];
                  const checked = selectedScopes.includes(scope);
                  const disabled =
                    details.readonlyResource && scope !== McpScope.READ;

                  return (
                    <button
                      key={scope}
                      type="button"
                      disabled={disabled}
                      onClick={() => toggleScope(scope)}
                      className={`flex w-full items-start gap-2.5 rounded-2xl border px-3.5 py-2.5 text-left transition-colors disabled:opacity-40 cursor-pointer ${
                        checked
                          ? "border-accent-border bg-accent-subtle/60"
                          : "border-border-default bg-surface hover:border-border-hover"
                      }`}
                    >
                      {checked ? (
                        <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                      ) : (
                        <Square className="mt-0.5 h-4 w-4 shrink-0 text-content-muted" />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold text-content-primary">
                            {meta.label}
                          </span>
                          <Badge variant={meta.risk}>{scope}</Badge>
                        </div>
                        <p className="mt-0.5 text-[11px] text-content-muted">
                          {meta.description}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {selectedScopes.includes(McpScope.EXEC) ||
            selectedScopes.includes(McpScope.ADMIN) ? (
              <div className="flex items-start gap-2 rounded-2xl border border-warning-border bg-warning-subtle px-3.5 py-2.5 text-xs text-warning">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  This token permits shell command execution on the selected
                  servers. All commands are logged to the Audit Log and can be
                  revoked anytime.
                </span>
              </div>
            ) : null}

            <div className="flex items-center justify-end gap-2.5 border-t border-border-subtle pt-4">
              <Button
                variant="ghost"
                disabled={submitting}
                onClick={() => void handleDecision(false)}
              >
                Deny
              </Button>
              <Button
                isLoading={submitting}
                disabled={
                  (details.requiresServers && selectedServers.length === 0) ||
                  selectedScopes.length === 0
                }
                onClick={() => void handleDecision(true)}
              >
                <Lock className="h-4 w-4" />
                <span>Approve Access</span>
              </Button>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
