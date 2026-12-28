import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  Blocks,
  CheckCircle2,
  Clock,
  Edit3,
  Globe,
  KeyRound,
  Plus,
  RefreshCw,
  Server,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Wrench,
  XCircle,
} from "lucide-react";
import {
  McpProviderKind,
  ProviderStatus,
  SseEventType,
  ToolPrefixMode,
  UpstreamAuthType,
  UpstreamOAuthStatus,
  UpstreamTransport,
  UserRole,
  type DashboardSummary,
  type McpModuleDescriptor,
  type ProvidersListResponse,
  type SyncProviderResult,
  type UpstreamOAuthAuthorizeResponse,
  type UpstreamProviderRecord,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useAuth } from "../../context/AuthContext";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { ConfirmDialog } from "../../common/components/ui/ConfirmDialog";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { Input, Textarea } from "../../common/components/ui/Input";
import { Modal } from "../../common/components/ui/Modal";
import { PageHeader, Section } from "../../common/components/ui/Section";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .replace(/-+/g, "-")
    .slice(0, 48);
}

function formatTransportLabel(transport: UpstreamTransport): string {
  switch (transport) {
    case UpstreamTransport.STREAMABLE_HTTP:
      return "Streamable HTTP";
    case UpstreamTransport.SSE:
      return "SSE";
    case UpstreamTransport.STDIO:
      return "Local stdio";
  }
}

function parseEnvLines(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    const val = line.slice(eqIdx + 1);
    if (key) out[key] = val;
  }
  return out;
}

function isOAuthAuthType(authType: UpstreamAuthType): boolean {
  return (
    authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS ||
    authType === UpstreamAuthType.OAUTH2_AUTH_CODE
  );
}

function getOAuthBadgeMeta(status: UpstreamOAuthStatus): {
  label: string;
  variant: "success" | "warning" | "danger" | "default";
} {
  switch (status) {
    case UpstreamOAuthStatus.CONNECTED:
      return { label: "OAuth connected", variant: "success" };
    case UpstreamOAuthStatus.PENDING_AUTHORIZATION:
      return { label: "Auth required", variant: "warning" };
    case UpstreamOAuthStatus.EXPIRED:
      return { label: "OAuth expired", variant: "danger" };
    case UpstreamOAuthStatus.ERROR:
      return { label: "OAuth error", variant: "danger" };
    default:
      return { label: "OAuth not configured", variant: "default" };
  }
}

export function ProvidersView() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const toast = useToast();
  const isAdmin = user?.role === UserRole.ADMIN;

  const [builtinModules, setBuiltinModules] = useState<McpModuleDescriptor[]>(
    [],
  );
  const [upstreams, setUpstreams] = useState<UpstreamProviderRecord[]>([]);
  const [stdioEnabled, setStdioEnabled] = useState(false);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [authorizingId, setAuthorizingId] = useState<string | null>(null);
  const [syncFeedback, setSyncFeedback] = useState<
    Record<string, SyncProviderResult>
  >({});

  // Delete confirmation dialog
  const [deletingTarget, setDeletingTarget] =
    useState<UpstreamProviderRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Create / Edit Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<UpstreamProviderRecord | null>(null);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [description, setDescription] = useState("");
  const [transport, setTransport] = useState<UpstreamTransport>(
    UpstreamTransport.STREAMABLE_HTTP,
  );
  const [url, setUrl] = useState("");
  const [authType, setAuthType] = useState<UpstreamAuthType>(
    UpstreamAuthType.NONE,
  );
  const [authHeaderName, setAuthHeaderName] = useState("X-API-Key");
  const [authSecret, setAuthSecret] = useState("");
  const [customHeadersText, setCustomHeadersText] = useState("");
  const [oauthClientId, setOauthClientId] = useState("");
  const [oauthClientSecret, setOauthClientSecret] = useState("");
  const [oauthScopes, setOauthScopes] = useState("");
  const [oauthAudience, setOauthAudience] = useState("");
  const [oauthIssuerUrl, setOauthIssuerUrl] = useState("");
  const [oauthAuthorizationUrl, setOauthAuthorizationUrl] = useState("");
  const [oauthTokenUrl, setOauthTokenUrl] = useState("");
  const [oauthRegistrationUrl, setOauthRegistrationUrl] = useState("");
  const [allowPrivateNetwork, setAllowPrivateNetwork] = useState(true);
  const [command, setCommand] = useState("");
  const [argsText, setArgsText] = useState("");
  const [cwd, setCwd] = useState("");
  const [envText, setEnvText] = useState("");
  const [prefixMode, setPrefixMode] = useState<ToolPrefixMode>(
    ToolPrefixMode.AUTO,
  );
  const [toolPrefix, setToolPrefix] = useState("");
  const [autoEnableNewTools, setAutoEnableNewTools] = useState(true);
  const [timeoutMs, setTimeoutMs] = useState("30000");
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const loadData = useCallback(async (withSpinner = false) => {
    if (withSpinner) setRefreshing(true);
    try {
      const [provRes, sumRes] = await Promise.all([
        apiRequest<ProvidersListResponse>("/providers"),
        apiRequest<DashboardSummary>("/dashboard/summary"),
      ]);
      setBuiltinModules(provRes.builtinModules);
      setUpstreams(provRes.items);
      setStdioEnabled(provRes.stdioEnabled);
      setSummary(sumRes);
    } finally {
      setLoading(false);
      if (withSpinner) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    const oauthState = searchParams.get("oauth");
    if (!oauthState) return;
    const oauthErr = searchParams.get("oauth_error");
    if (oauthState === "error") {
      toast.error(
        "OAuth authorization failed",
        oauthErr === "invalid_state"
          ? "Authorization state expired or was already used. Please try again."
          : "Upstream OAuth authorization did not complete.",
      );
    }
    navigate("/providers", { replace: true });
  }, [navigate, searchParams, toast]);

  useSSE({
    [SseEventType.SERVER_STATUS_UPDATED]: () => void loadData(),
    [SseEventType.PROVIDER_UPDATED]: () => void loadData(),
  });

  const openCreateModal = () => {
    setEditing(null);
    setName("");
    setSlug("");
    setSlugTouched(false);
    setDescription("");
    setTransport(UpstreamTransport.STREAMABLE_HTTP);
    setUrl("");
    setAuthType(UpstreamAuthType.NONE);
    setAuthHeaderName("X-API-Key");
    setAuthSecret("");
    setCustomHeadersText("");
    setOauthClientId("");
    setOauthClientSecret("");
    setOauthScopes("");
    setOauthAudience("");
    setOauthIssuerUrl("");
    setOauthAuthorizationUrl("");
    setOauthTokenUrl("");
    setOauthRegistrationUrl("");
    setAllowPrivateNetwork(true);
    setCommand("");
    setArgsText("");
    setCwd("");
    setEnvText("");
    setPrefixMode(ToolPrefixMode.AUTO);
    setToolPrefix("");
    setAutoEnableNewTools(true);
    setTimeoutMs("30000");
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (prov: UpstreamProviderRecord) => {
    setEditing(prov);
    setName(prov.name);
    setSlug(prov.slug);
    setSlugTouched(true);
    setDescription(prov.description);
    setTransport(prov.transport);
    setUrl(prov.url ?? "");
    setAuthType(prov.authType);
    setAuthHeaderName(prov.authHeaderName || "X-API-Key");
    setAuthSecret("");
    setCustomHeadersText("");
    setOauthClientId(prov.oauth?.clientId ?? "");
    setOauthClientSecret("");
    setOauthScopes(prov.oauth?.scopes ?? "");
    setOauthAudience(prov.oauth?.audience ?? "");
    setOauthIssuerUrl(prov.oauth?.issuerUrl ?? "");
    setOauthAuthorizationUrl(prov.oauth?.authorizationUrl ?? "");
    setOauthTokenUrl(prov.oauth?.tokenUrl ?? "");
    setOauthRegistrationUrl(prov.oauth?.registrationUrl ?? "");
    setAllowPrivateNetwork(prov.allowPrivateNetwork);
    setCommand(prov.command ?? "");
    setArgsText(prov.args.join("\n"));
    setCwd(prov.cwd ?? "");
    setEnvText("");
    setPrefixMode(prov.prefixMode);
    setToolPrefix(prov.toolPrefix);
    setAutoEnableNewTools(prov.autoEnableNewTools);
    setTimeoutMs(String(prov.timeoutMs));
    setFormError(null);
    setModalOpen(true);
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormError(null);

    try {
      const isStdio = transport === UpstreamTransport.STDIO;
      let parsedCustomHeaders: Record<string, string> | undefined;
      if (
        !isStdio &&
        authType === UpstreamAuthType.CUSTOM_HEADERS &&
        customHeadersText.trim()
      ) {
        try {
          parsedCustomHeaders = JSON.parse(customHeadersText) as Record<
            string,
            string
          >;
        } catch {
          throw new Error("Custom Headers must be a valid JSON object");
        }
      }

      const parsedArgs = argsText
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      const parsedEnv = envText.trim() ? parseEnvLines(envText) : undefined;
      const timeoutNum = Number.parseInt(timeoutMs, 10) || 30000;
      const isOAuth = !isStdio && isOAuthAuthType(authType);
      const oauthPayload = isOAuth
        ? {
            clientId: oauthClientId.trim() || null,
            ...(oauthClientSecret.trim()
              ? { clientSecret: oauthClientSecret.trim() }
              : {}),
            scopes: oauthScopes.trim() || null,
            audience:
              authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS
                ? oauthAudience.trim() || null
                : null,
            issuerUrl: oauthIssuerUrl.trim() || null,
            tokenUrl: oauthTokenUrl.trim() || null,
            authorizationUrl:
              authType === UpstreamAuthType.OAUTH2_AUTH_CODE
                ? oauthAuthorizationUrl.trim() || null
                : null,
            registrationUrl:
              authType === UpstreamAuthType.OAUTH2_AUTH_CODE
                ? oauthRegistrationUrl.trim() || null
                : null,
          }
        : undefined;

      if (editing) {
        await apiRequest(`/providers/${editing.id}`, {
          method: "PATCH",
          body: JSON.stringify({
            name: name.trim(),
            description: description.trim(),
            transport,
            prefixMode,
            toolPrefix: toolPrefix.trim() || editing.slug,
            autoEnableNewTools,
            timeoutMs: timeoutNum,
            ...(isStdio
              ? {
                  command: command.trim(),
                  args: parsedArgs,
                  cwd: cwd.trim() || null,
                  ...(parsedEnv ? { env: parsedEnv } : {}),
                }
              : {
                  url: url.trim(),
                  authType,
                  authHeaderName:
                    authType === UpstreamAuthType.API_KEY_HEADER
                      ? authHeaderName.trim() || "X-API-Key"
                      : null,
                  ...(authSecret.trim()
                    ? { authSecret: authSecret.trim() }
                    : {}),
                  ...(parsedCustomHeaders
                    ? { customHeaders: parsedCustomHeaders }
                    : {}),
                  ...(oauthPayload ? { oauth: oauthPayload } : {}),
                  allowPrivateNetwork,
                }),
          }),
        });
        toast.success("Provider updated", `${name.trim()} saved successfully.`);
      } else {
        const finalSlug = slug.trim() || slugify(name);
        await apiRequest("/providers", {
          method: "POST",
          body: JSON.stringify({
            slug: finalSlug,
            name: name.trim(),
            description: description.trim(),
            transport,
            prefixMode,
            toolPrefix: toolPrefix.trim() || finalSlug,
            autoEnableNewTools,
            timeoutMs: timeoutNum,
            ...(isStdio
              ? {
                  command: command.trim(),
                  args: parsedArgs,
                  ...(cwd.trim() ? { cwd: cwd.trim() } : {}),
                  ...(parsedEnv ? { env: parsedEnv } : {}),
                }
              : {
                  url: url.trim(),
                  authType,
                  ...(authType === UpstreamAuthType.API_KEY_HEADER
                    ? { authHeaderName: authHeaderName.trim() || "X-API-Key" }
                    : {}),
                  ...(authSecret.trim()
                    ? { authSecret: authSecret.trim() }
                    : {}),
                  ...(parsedCustomHeaders
                    ? { customHeaders: parsedCustomHeaders }
                    : {}),
                  ...(oauthPayload ? { oauth: oauthPayload } : {}),
                  allowPrivateNetwork,
                }),
          }),
        });
        toast.success(
          "Upstream server added",
          `${name.trim()} (/mcp/${finalSlug}) is ready.`,
        );
      }

      setModalOpen(false);
      await loadData();
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to save provider";
      setFormError(msg);
      toast.error("Save failed", msg);
    } finally {
      setSaving(false);
    }
  };

  const handleSync = async (prov: UpstreamProviderRecord) => {
    setSyncingId(prov.id);
    try {
      const res = await apiRequest<SyncProviderResult>(
        `/providers/${prov.id}/sync`,
        { method: "POST" },
      );
      setSyncFeedback((prev) => ({ ...prev, [prov.id]: res }));
      if (res.ok) {
        const extras: string[] = [];
        if (res.newToolCount > 0) extras.push(`${res.newToolCount} new`);
        if (res.driftedTools.length > 0)
          extras.push(`${res.driftedTools.length} drifted`);
        const suffix = extras.length > 0 ? ` (${extras.join(", ")})` : "";
        const syncMsg = `Discovered ${res.discoveredCount} tool(s)${suffix} from ${prov.name} in ${res.latencyMs}ms.`;
        if (res.driftedTools.length > 0) {
          toast.warning("Tool drift detected", syncMsg);
        } else {
          toast.success("Tools synced", syncMsg);
        }
      } else {
        toast.error("Sync failed", res.error || "Could not sync upstream tools");
      }
      await loadData();
    } catch (err: unknown) {
      toast.error(
        "Sync failed",
        err instanceof Error ? err.message : "Upstream sync error",
      );
    } finally {
      setSyncingId(null);
    }
  };

  const handleAuthorizeOAuth = async (prov: UpstreamProviderRecord) => {
    setAuthorizingId(prov.id);
    try {
      const res = await apiRequest<UpstreamOAuthAuthorizeResponse>(
        `/providers/${prov.id}/oauth/authorize`,
        { method: "POST" },
      );
      window.location.assign(res.authorizeUrl);
    } catch (err: unknown) {
      toast.error(
        "Authorization failed",
        err instanceof Error
          ? err.message
          : "Could not start upstream OAuth flow",
      );
      setAuthorizingId(null);
    }
  };

  const handleToggleEnabled = async (prov: UpstreamProviderRecord) => {
    try {
      await apiRequest(`/providers/${prov.id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: !prov.enabled }),
      });
      toast.info(
        prov.enabled ? "Provider disabled" : "Provider enabled",
        `${prov.name} updated.`,
      );
      await loadData();
    } catch (err: unknown) {
      toast.error(
        "Update failed",
        err instanceof Error ? err.message : "Could not toggle provider",
      );
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingTarget) return;
    setDeleting(true);
    try {
      await apiRequest(`/providers/${deletingTarget.id}`, {
        method: "DELETE",
      });
      toast.success(
        "Provider deleted",
        `${deletingTarget.name} was removed from MCP endpoints.`,
      );
      setDeletingTarget(null);
      await loadData();
    } catch (err: unknown) {
      toast.error(
        "Delete failed",
        err instanceof Error ? err.message : "Failed to delete provider",
      );
    } finally {
      setDeleting(false);
    }
  };

  const totalProviders = builtinModules.length + upstreams.length;
  const totalTools = summary?.tools.length ?? 0;

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      <PageHeader
        title={
          <>
            <Blocks className="h-6 w-6 text-accent" />
            <span>Providers</span>
          </>
        }
        description="Built-in MCP modules and external HTTP, SSE, or local stdio MCP servers."
        action={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={refreshing}
              onClick={() => void loadData(true)}
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5", refreshing && "animate-spin")}
              />
              <span>Refresh</span>
            </Button>
            {isAdmin && (
              <Button size="sm" onClick={openCreateModal}>
                <Plus className="h-3.5 w-3.5" />
                <span>Add Upstream Server</span>
              </Button>
            )}
          </>
        }
      />

      {/* Summary Chips */}
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="accent">
          {totalProviders} {totalProviders === 1 ? "provider" : "providers"}
        </Badge>
        <Badge variant="info">{totalTools} tools exposed</Badge>
        <Badge variant="default">
          {upstreams.length} upstream{" "}
          {upstreams.length === 1 ? "server" : "servers"}
        </Badge>
      </div>

      {/* Built-in Modules */}
      <Section
        title="Built-in Modules"
        description="Built-in MCP modules included with PrivateMCP."
      >
        {loading && builtinModules.length === 0 ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Skeleton className="h-52 rounded-2xl" />
            <Skeleton className="h-52 rounded-2xl" />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {builtinModules.map((mod) => {
              const isServerOps = mod.id === "server-ops";
              return (
                <Card
                  key={mod.id}
                  className="flex flex-col justify-between gap-4"
                >
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-3">
                        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-subtle text-accent">
                          {isServerOps ? (
                            <Server className="h-5 w-5" />
                          ) : (
                            <Blocks className="h-5 w-5" />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="truncate text-sm font-semibold text-content-primary">
                              {mod.name}
                            </h3>
                            <code className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-[10px] text-content-secondary">
                              {mod.id}
                            </code>
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            <Badge variant="accent">Built-in Module</Badge>
                            <Badge variant="default">v{mod.version}</Badge>
                          </div>
                        </div>
                      </div>
                      <Badge variant="success">Active</Badge>
                    </div>

                    <p className="text-xs leading-relaxed text-content-secondary">
                      {mod.description}
                    </p>

                    <div className="grid grid-cols-2 gap-2.5 text-xs">
                      <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2.5">
                        <div className="text-[11px] text-content-muted">
                          Tools &amp; Prompts
                        </div>
                        <div className="mt-0.5 font-semibold text-content-primary">
                          {mod.toolCount} tools · {mod.promptCount} prompts
                        </div>
                        <div className="text-[11px] text-content-muted">
                          {mod.readonlyToolCount} read-only safe
                        </div>
                      </div>

                      {isServerOps && summary ? (
                        <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2.5">
                          <div className="text-[11px] text-content-muted">
                            Managed Hosts
                          </div>
                          <div className="mt-0.5 font-semibold text-content-primary">
                            {summary.servers.online} / {summary.servers.total}{" "}
                            online
                          </div>
                          <div className="text-[11px] text-content-muted">
                            {summary.servers.enabled} enabled for MCP
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-3">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() =>
                        navigate(`/tools?module=${encodeURIComponent(mod.id)}`)
                      }
                    >
                      <Wrench className="h-3.5 w-3.5" />
                      <span>Browse Tools</span>
                    </Button>

                    {isServerOps && (
                      <Button
                        size="sm"
                        onClick={() => navigate("/providers/server-ops")}
                      >
                        <Server className="h-3.5 w-3.5" />
                        <span>Manage Hosts</span>
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </Section>

      {/* Upstream MCP Servers */}
      <Section
        title="Upstream MCP Servers"
        description="Proxy external Streamable HTTP, SSE, or local stdio MCP servers behind PrivateMCP OAuth, API keys, and audit logs."
      >
        {upstreams.length === 0 ? (
          <EmptyState
            icon={<Globe className="h-6 w-6" />}
            title="No upstream MCP servers yet"
            description="Connect an external HTTP, SSE, or local stdio MCP server to expose its tools through PrivateMCP."
            actionLabel={isAdmin ? "Add Upstream Server" : undefined}
            onAction={isAdmin ? openCreateModal : undefined}
          />
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {upstreams.map((prov) => {
              const fb = syncFeedback[prov.id];
              const isStdio = prov.kind === McpProviderKind.UPSTREAM_STDIO;
              const statusVariant =
                prov.status === ProviderStatus.ONLINE
                  ? "success"
                  : prov.status === ProviderStatus.ERROR
                    ? "danger"
                    : "default";

              return (
                <Card
                  key={prov.id}
                  className="flex flex-col justify-between gap-4"
                >
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-3">
                        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-border-default bg-canvas text-accent">
                          {isStdio ? (
                            <Terminal className="h-5 w-5" />
                          ) : (
                            <Globe className="h-5 w-5" />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="truncate text-sm font-semibold text-content-primary">
                              {prov.name}
                            </h3>
                            <code className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-[10px] text-content-secondary">
                              {prov.slug}
                            </code>
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            <Badge variant="info">
                              {formatTransportLabel(prov.transport)}
                            </Badge>
                            <Badge variant={statusVariant}>{prov.status}</Badge>
                            <Badge variant={prov.enabled ? "accent" : "default"}>
                              {prov.enabled ? "Enabled" : "Disabled"}
                            </Badge>
                            {prov.oauth && (
                              <Badge
                                variant={
                                  getOAuthBadgeMeta(prov.oauth.status).variant
                                }
                              >
                                <KeyRound className="h-3 w-3" />
                                {getOAuthBadgeMeta(prov.oauth.status).label}
                              </Badge>
                            )}
                            {!prov.autoEnableNewTools && (
                              <Badge variant="outline">Manual approval</Badge>
                            )}
                            {prov.driftedToolCount > 0 && (
                              <Badge variant="warning">
                                <AlertTriangle className="h-3 w-3" />
                                {prov.driftedToolCount} drifted
                              </Badge>
                            )}
                            {prov.pendingToolCount > 0 && (
                              <Badge variant="info">
                                <Clock className="h-3 w-3" />
                                {prov.pendingToolCount} pending
                              </Badge>
                            )}
                          </div>
                        </div>
                      </div>
                    </div>

                    {prov.description && (
                      <p className="text-xs leading-relaxed text-content-secondary">
                        {prov.description}
                      </p>
                    )}

                    <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2.5 text-[11px]">
                      <div className="truncate font-mono text-content-primary">
                        {isStdio
                          ? `${prov.command} ${prov.args.join(" ")}`.trim()
                          : prov.url}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-2 text-content-muted">
                        <span>
                          {prov.enabledToolCount}/{prov.toolCount} tools enabled
                        </span>
                        <span>·</span>
                        <span>{prov.readonlyToolCount} read-only</span>
                        <span>·</span>
                        <span>
                          Prefix:{" "}
                          <code className="font-mono">{prov.toolPrefix}</code> (
                          {prov.prefixMode})
                        </span>
                        {prov.lastSyncedAt && (
                          <>
                            <span>·</span>
                            <span>
                              Synced {formatRelativeTime(prov.lastSyncedAt)}
                            </span>
                          </>
                        )}
                      </div>
                    </div>

                    {(fb || prov.lastError) && (
                      <div
                        className={cn(
                          "flex items-start gap-2 rounded-xl border px-3 py-2 text-[11px]",
                          fb?.ok
                            ? "border-success-border bg-success-subtle text-success"
                            : "border-danger-border bg-danger-subtle text-danger",
                        )}
                      >
                        {fb?.ok ? (
                          <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        ) : (
                          <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        )}
                        <span className="min-w-0 break-words">
                          {fb?.ok
                            ? `Synced ${fb.discoveredCount} tool(s)${
                                fb.newToolCount > 0 || fb.driftedTools.length > 0
                                  ? ` (${[
                                      fb.newToolCount > 0
                                        ? `${fb.newToolCount} new`
                                        : null,
                                      fb.driftedTools.length > 0
                                        ? `${fb.driftedTools.length} drifted`
                                        : null,
                                    ]
                                      .filter(Boolean)
                                      .join(", ")})`
                                  : ""
                              } in ${fb.latencyMs}ms.`
                            : fb?.error || prov.lastError}
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={syncingId === prov.id}
                        onClick={() => void handleSync(prov)}
                      >
                        <RefreshCw
                          className={cn(
                            "h-3.5 w-3.5",
                            syncingId === prov.id && "animate-spin",
                          )}
                        />
                        <span>Sync Tools</span>
                      </Button>

                      <Button
                        size="sm"
                        onClick={() => navigate(`/providers/${prov.id}`)}
                      >
                        <SlidersHorizontal className="h-3.5 w-3.5" />
                        <span>Configure Tools</span>
                      </Button>

                      {isAdmin &&
                        prov.authType === UpstreamAuthType.OAUTH2_AUTH_CODE && (
                          <Button
                            variant="secondary"
                            size="sm"
                            isLoading={authorizingId === prov.id}
                            onClick={() => void handleAuthorizeOAuth(prov)}
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            <span>
                              {prov.oauth?.status ===
                              UpstreamOAuthStatus.CONNECTED
                                ? "Reconnect"
                                : "Authorize"}
                            </span>
                          </Button>
                        )}
                    </div>

                    {isAdmin && (
                      <div className="flex items-center gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => void handleToggleEnabled(prov)}
                        >
                          {prov.enabled ? "Disable" : "Enable"}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={`Edit ${prov.name}`}
                          onClick={() => openEditModal(prov)}
                          className="h-8 w-8"
                        >
                          <Edit3 className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={`Delete ${prov.name}`}
                          onClick={() => setDeletingTarget(prov)}
                          className="h-8 w-8 text-content-muted hover:text-danger"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    )}
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </Section>

      {/* Add / Edit Upstream Server Modal */}
      <Modal
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        maxWidth="2xl"
        title={
          editing
            ? `Edit Upstream Server — ${editing.name}`
            : "Add Upstream Server"
        }
        description="Proxy an external HTTP, SSE, or local stdio MCP server through PrivateMCP."
      >
        <form onSubmit={handleSave} className="space-y-4">
          {formError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              id="prov-name"
              name="name"
              label="Display Name"
              value={name}
              onChange={(e) => {
                const next = e.target.value;
                setName(next);
                if (!editing && !slugTouched) {
                  setSlug(slugify(next));
                }
              }}
              placeholder="e.g. GitHub MCP, Postgres ReadOnly"
              required
            />

            <Input
              id="prov-slug"
              name="slug"
              label="Slug (Module ID)"
              value={slug}
              disabled={Boolean(editing)}
              onChange={(e) => {
                setSlugTouched(true);
                setSlug(e.target.value.toLowerCase());
              }}
              placeholder="e.g. github-mcp"
              className="font-mono"
              required
            />
          </div>

          <Input
            id="prov-desc"
            name="description"
            label="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional summary of what this upstream MCP provides"
          />

          {/* Transport Picker */}
          <div className="space-y-1.5">
            <div className="text-xs font-medium text-content-secondary">
              Transport
            </div>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  {
                    id: UpstreamTransport.STREAMABLE_HTTP,
                    label: "Streamable HTTP",
                    disabled: false,
                  },
                  {
                    id: UpstreamTransport.SSE,
                    label: "SSE (Legacy)",
                    disabled: false,
                  },
                  {
                    id: UpstreamTransport.STDIO,
                    label: "Local stdio",
                    disabled: !stdioEnabled,
                  },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  disabled={opt.disabled}
                  onClick={() => setTransport(opt.id)}
                  className={cn(
                    "rounded-2xl border px-3 py-2.5 text-xs font-medium transition-colors cursor-pointer disabled:opacity-45",
                    transport === opt.id
                      ? "border-accent bg-accent-subtle text-accent font-semibold"
                      : "border-border-default bg-surface text-content-secondary hover:border-border-hover",
                  )}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {!stdioEnabled && (
              <p className="text-[11px] text-content-muted">
                Local <code className="font-mono">stdio</code> providers are
                disabled on this server (set{" "}
                <code className="font-mono">ENABLE_STDIO_PROVIDERS=true</code>).
              </p>
            )}
          </div>

          {transport !== UpstreamTransport.STDIO ? (
            <div className="space-y-3 rounded-2xl border border-border-subtle bg-canvas p-4">
              <Input
                id="prov-url"
                name="url"
                label="Upstream MCP Endpoint URL"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://mcp.example.com/mcp or http://mcp-svc:8080/mcp"
                required
              />

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="prov-auth-type"
                    className="block text-xs font-medium text-content-secondary"
                  >
                    Upstream Authentication
                  </label>
                  <select
                    id="prov-auth-type"
                    name="authType"
                    value={authType}
                    onChange={(e) =>
                      setAuthType(e.target.value as UpstreamAuthType)
                    }
                    className="w-full rounded-[14px] border border-border-default bg-surface px-3.5 py-2.5 text-sm text-content-primary outline-none focus:border-accent"
                  >
                    <option value={UpstreamAuthType.NONE}>None</option>
                    <option value={UpstreamAuthType.BEARER}>Bearer Token</option>
                    <option value={UpstreamAuthType.API_KEY_HEADER}>
                      API Key Header
                    </option>
                    <option value={UpstreamAuthType.CUSTOM_HEADERS}>
                      Custom Headers (JSON)
                    </option>
                    <option value={UpstreamAuthType.OAUTH2_AUTH_CODE}>
                      OAuth 2.1 (Authorization Code + PKCE)
                    </option>
                    <option value={UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS}>
                      OAuth 2.1 (Client Credentials)
                    </option>
                  </select>
                </div>

                {authType === UpstreamAuthType.API_KEY_HEADER && (
                  <Input
                    id="prov-auth-header"
                    name="authHeaderName"
                    label="Header Name"
                    value={authHeaderName}
                    onChange={(e) => setAuthHeaderName(e.target.value)}
                    placeholder="X-API-Key"
                  />
                )}
              </div>

              {(authType === UpstreamAuthType.BEARER ||
                authType === UpstreamAuthType.API_KEY_HEADER) && (
                <Input
                  id="prov-auth-secret"
                  name="authSecret"
                  type="password"
                  label={
                    editing?.hasSecretConfig
                      ? "Secret Token (leave blank to keep existing)"
                      : "Secret Token (stored encrypted)"
                  }
                  value={authSecret}
                  onChange={(e) => setAuthSecret(e.target.value)}
                  placeholder="Token or API key..."
                />
              )}

              {authType === UpstreamAuthType.CUSTOM_HEADERS && (
                <Textarea
                  id="prov-custom-headers"
                  name="customHeaders"
                  label="Custom Headers JSON (stored encrypted)"
                  rows={3}
                  value={customHeadersText}
                  onChange={(e) => setCustomHeadersText(e.target.value)}
                  placeholder='{"X-Tenant-Id": "team-a", "Authorization": "Token ..."}'
                />
              )}

              {isOAuthAuthType(authType) && (
                <div className="space-y-3 rounded-xl border border-border-subtle bg-surface p-3.5">
                  <div className="text-xs font-medium text-content-primary">
                    {authType === UpstreamAuthType.OAUTH2_AUTH_CODE
                      ? "OAuth 2.1 Authorization Code + PKCE"
                      : "OAuth 2.1 Client Credentials"}
                  </div>
                  <p className="text-[11px] text-content-muted">
                    {authType === UpstreamAuthType.OAUTH2_AUTH_CODE
                      ? "Endpoints are auto-discovered via RFC 9728 / RFC 8414. Leave Client ID blank to use Dynamic Client Registration (DCR) when supported, then authorize from the provider page."
                      : "Tokens are requested automatically from the discovered or configured Token URL and refreshed before expiry."}
                  </p>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Input
                      id="prov-oauth-client-id"
                      name="oauthClientId"
                      label={
                        authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS
                          ? "Client ID"
                          : "Client ID (optional for DCR)"
                      }
                      value={oauthClientId}
                      onChange={(e) => setOauthClientId(e.target.value)}
                      placeholder={
                        authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS
                          ? "client_id"
                          : "Leave blank for DCR"
                      }
                      required={
                        authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS
                      }
                    />

                    <Input
                      id="prov-oauth-client-secret"
                      name="oauthClientSecret"
                      type="password"
                      label={
                        editing?.oauth?.hasClientSecret
                          ? "Client Secret (leave blank to keep existing)"
                          : "Client Secret (encrypted, optional for public PKCE)"
                      }
                      value={oauthClientSecret}
                      onChange={(e) => setOauthClientSecret(e.target.value)}
                      placeholder="Client secret..."
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Input
                      id="prov-oauth-scopes"
                      name="oauthScopes"
                      label="Scopes (optional, space-separated)"
                      value={oauthScopes}
                      onChange={(e) => setOauthScopes(e.target.value)}
                      placeholder="e.g. mcp:read mcp:write"
                    />

                    {authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS && (
                      <Input
                        id="prov-oauth-audience"
                        name="oauthAudience"
                        label="Audience (optional)"
                        value={oauthAudience}
                        onChange={(e) => setOauthAudience(e.target.value)}
                        placeholder="https://api.example.com"
                      />
                    )}
                  </div>

                  <details className="rounded-xl border border-border-subtle bg-canvas px-3 py-2 text-xs">
                    <summary className="cursor-pointer font-medium text-content-secondary">
                      Manual Endpoint Overrides (optional)
                    </summary>
                    <div className="mt-3 space-y-3 pb-1">
                      <Input
                        id="prov-oauth-issuer"
                        name="oauthIssuerUrl"
                        label="Issuer URL"
                        value={oauthIssuerUrl}
                        onChange={(e) => setOauthIssuerUrl(e.target.value)}
                        placeholder="https://auth.example.com"
                      />
                      <Input
                        id="prov-oauth-token-url"
                        name="oauthTokenUrl"
                        label="Token Endpoint URL"
                        value={oauthTokenUrl}
                        onChange={(e) => setOauthTokenUrl(e.target.value)}
                        placeholder="https://auth.example.com/oauth/token"
                      />
                      {authType === UpstreamAuthType.OAUTH2_AUTH_CODE && (
                        <>
                          <Input
                            id="prov-oauth-auth-url"
                            name="oauthAuthorizationUrl"
                            label="Authorization Endpoint URL"
                            value={oauthAuthorizationUrl}
                            onChange={(e) =>
                              setOauthAuthorizationUrl(e.target.value)
                            }
                            placeholder="https://auth.example.com/oauth/authorize"
                          />
                          <Input
                            id="prov-oauth-reg-url"
                            name="oauthRegistrationUrl"
                            label="Registration Endpoint URL (DCR)"
                            value={oauthRegistrationUrl}
                            onChange={(e) =>
                              setOauthRegistrationUrl(e.target.value)
                            }
                            placeholder="https://auth.example.com/oauth/register"
                          />
                        </>
                      )}
                    </div>
                  </details>
                </div>
              )}

              <label className="flex items-center gap-2 text-xs text-content-secondary cursor-pointer pt-1">
                <input
                  id="prov-allow-private"
                  name="allowPrivateNetwork"
                  type="checkbox"
                  checked={allowPrivateNetwork}
                  onChange={(e) => setAllowPrivateNetwork(e.target.checked)}
                  className="rounded border-border-default accent-accent"
                />
                <span>
                  Allow private / LAN / localhost HTTP URLs (for Docker &amp;
                  homelab services)
                </span>
              </label>
            </div>
          ) : (
            <div className="space-y-3 rounded-2xl border border-border-subtle bg-canvas p-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Input
                  id="prov-cmd"
                  name="command"
                  label="Command"
                  value={command}
                  onChange={(e) => setCommand(e.target.value)}
                  placeholder="e.g. npx, node, uvx"
                  required
                />

                <Input
                  id="prov-cwd"
                  name="cwd"
                  label="Working Directory (optional)"
                  value={cwd}
                  onChange={(e) => setCwd(e.target.value)}
                  placeholder="/opt/mcp-tools"
                />
              </div>

              <Textarea
                id="prov-args"
                name="args"
                label="Arguments (one per line)"
                rows={3}
                className="font-mono text-xs"
                value={argsText}
                onChange={(e) => setArgsText(e.target.value)}
                placeholder={"-y\n@modelcontextprotocol/server-memory"}
              />

              <Textarea
                id="prov-env"
                name="env"
                label={
                  editing && editing.envKeys.length > 0
                    ? `Environment Variables (KEY=VALUE per line, encrypted — existing: ${editing.envKeys.join(", ")})`
                    : "Environment Variables (KEY=VALUE per line, encrypted)"
                }
                rows={2}
                className="font-mono text-xs"
                value={envText}
                onChange={(e) => setEnvText(e.target.value)}
                placeholder={"API_TOKEN=secret\nNODE_ENV=production"}
              />
            </div>
          )}

          {/* Prefix & Timeout */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label
                htmlFor="prov-prefix-mode"
                className="block text-xs font-medium text-content-secondary"
              >
                Tool Prefix Mode
              </label>
              <select
                id="prov-prefix-mode"
                name="prefixMode"
                value={prefixMode}
                onChange={(e) =>
                  setPrefixMode(e.target.value as ToolPrefixMode)
                }
                className="w-full rounded-[14px] border border-border-default bg-surface px-3.5 py-2.5 text-sm text-content-primary outline-none focus:border-accent"
              >
                <option value={ToolPrefixMode.AUTO}>Auto (on collision)</option>
                <option value={ToolPrefixMode.ALWAYS}>Always prefix</option>
                <option value={ToolPrefixMode.NEVER}>Never</option>
              </select>
            </div>

            <Input
              id="prov-tool-prefix"
              name="toolPrefix"
              label="Tool Prefix"
              value={toolPrefix}
              onChange={(e) => setToolPrefix(e.target.value.toLowerCase())}
              placeholder={slug || "prefix"}
              className="font-mono"
            />

            <Input
              id="prov-timeout"
              name="timeoutMs"
              label="Timeout (ms)"
              type="number"
              min={1000}
              max={300000}
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(e.target.value)}
            />
          </div>

          <div className="rounded-2xl border border-border-subtle bg-canvas p-3.5">
            <label className="flex items-start gap-2.5 text-xs text-content-primary cursor-pointer">
              <input
                id="prov-auto-enable"
                name="autoEnableNewTools"
                type="checkbox"
                checked={autoEnableNewTools}
                onChange={(e) => setAutoEnableNewTools(e.target.checked)}
                className="mt-0.5 rounded border-border-default accent-accent"
              />
              <span>
                <span className="font-medium">
                  Auto-enable newly discovered tools
                </span>
                <span className="mt-0.5 block text-[11px] text-content-muted">
                  When unchecked, new tools start disabled (pending approval)
                  and existing tools whose description, schema, or annotations
                  change on sync are paused until approved.
                </span>
              </span>
            </label>
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-border-subtle pt-4">
            <Button
              type="button"
              variant="ghost"
              onClick={() => setModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" isLoading={saving}>
              {editing ? "Save Changes" : "Add Server"}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        isOpen={Boolean(deletingTarget)}
        onClose={() => setDeletingTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete Upstream Server"
        description={`Delete upstream server "${deletingTarget?.name ?? ""}" (${deletingTarget?.slug ?? ""})? Its tools will immediately be removed from all MCP endpoints.`}
        confirmLabel="Delete Server"
        isDestructive
        isLoading={deleting}
      />
    </div>
  );
}
