import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertCircle,
  Ban,
  Blocks,
  Check,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Copy,
  Key,
  Plus,
  Server,
  ShieldAlert,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import {
  McpScope,
  SseEventType,
  UserRole,
  type ApiKeyRecord,
  type CreateApiKeyResponse,
  type DashboardSummary,
  type EndpointsListResponse,
  type McpEndpointRecord,
  type McpModuleDescriptor,
  type ProviderEndpointSummary,
  type ServerRecord,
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
import { Input } from "../../common/components/ui/Input";
import { Modal } from "../../common/components/ui/Modal";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";

const SCOPE_META: Record<
  McpScope,
  { label: string; description: string; risk: "info" | "warning" | "danger" }
> = {
  [McpScope.READ]: {
    label: "Read Access",
    description:
      "Inspect servers, list directories, search, and read files/logs.",
    risk: "info",
  },
  [McpScope.WRITE]: {
    label: "Write Files",
    description:
      "Create, edit, move, rollback, or delete files on authorized servers.",
    risk: "warning",
  },
  [McpScope.EXEC]: {
    label: "Execute Commands",
    description:
      "Run shell commands, background jobs, and systemd/Docker write actions.",
    risk: "danger",
  },
  [McpScope.ADMIN]: {
    label: "Full Admin",
    description: "Unrestricted MCP tool permissions across authorized targets.",
    risk: "danger",
  },
};

const EXPIRY_OPTIONS: Array<{ label: string; days: number | null }> = [
  { label: "Never expires", days: null },
  { label: "7 days", days: 7 },
  { label: "30 days", days: 30 },
  { label: "90 days", days: 90 },
  { label: "1 year", days: 365 },
];

export function ApiKeysView() {
  const { user, config } = useAuth();
  const toast = useToast();
  const [keys, setKeys] = useState<ApiKeyRecord[]>([]);
  const [servers, setServers] = useState<ServerRecord[]>([]);
  const [modules, setModules] = useState<McpModuleDescriptor[]>([]);
  const [customEndpoints, setCustomEndpoints] = useState<McpEndpointRecord[]>(
    [],
  );
  const [providerEndpoints, setProviderEndpoints] = useState<
    ProviderEndpointSummary[]
  >([]);
  const [loading, setLoading] = useState(true);

  // Create Modal
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [endpointSlug, setEndpointSlug] = useState<string>("");
  const [readonlyOnly, setReadonlyOnly] = useState(false);
  const [selectedScopes, setSelectedScopes] = useState<McpScope[]>([
    McpScope.READ,
  ]);
  const [selectedServers, setSelectedServers] = useState<string[]>([]);
  const [selectedModules, setSelectedModules] = useState<string[]>([]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [expiresInDays, setExpiresInDays] = useState<number | null>(90);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // One-time secret reveal modal
  const [createdResult, setCreatedResult] =
    useState<CreateApiKeyResponse | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Revoke / Delete confirm dialogs
  const [revokingTarget, setRevokingTarget] = useState<ApiKeyRecord | null>(
    null,
  );
  const [deletingTarget, setDeletingTarget] = useState<ApiKeyRecord | null>(
    null,
  );
  const [mutating, setMutating] = useState(false);

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [keysRes, serversRes, summaryRes, endpointsRes] = await Promise.all(
        [
          apiRequest<{ items: ApiKeyRecord[] }>("/api-keys"),
          apiRequest<{ items: ServerRecord[] }>("/servers"),
          apiRequest<DashboardSummary>("/dashboard/summary"),
          apiRequest<EndpointsListResponse>("/endpoints").catch(() => ({
            builtins: [],
            providerEndpoints: [],
            items: [],
          })),
        ],
      );
      setKeys(keysRes.items);
      setServers(serversRes.items);
      setModules(summaryRes.modules);
      setCustomEndpoints(endpointsRes.items.filter((e) => e.enabled));
      setProviderEndpoints(endpointsRes.providerEndpoints ?? []);
      setSelectedServers((prev) =>
        prev.length === 0
          ? serversRes.items.filter((s) => s.enabled).map((s) => s.id)
          : prev,
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useSSE({
    [SseEventType.API_KEY_UPDATED]: () => void loadData(true),
    [SseEventType.ENDPOINT_UPDATED]: () => void loadData(true),
  });

  const activeCount = useMemo(
    () =>
      keys.filter(
        (k) =>
          k.revokedAt === null &&
          (k.expiresAt === null || k.expiresAt > Date.now()),
      ).length,
    [keys],
  );

  const isViewer = user?.role === UserRole.VIEWER;
  const isAdmin = user?.role === UserRole.ADMIN;

  const selectedEndpoint = useMemo(
    () => customEndpoints.find((e) => e.slug === endpointSlug) ?? null,
    [customEndpoints, endpointSlug],
  );

  const selectedProviderEndpoint = useMemo(
    () => providerEndpoints.find((p) => p.slug === endpointSlug) ?? null,
    [providerEndpoints, endpointSlug],
  );

  const endpointForcesReadonly =
    endpointSlug === "mcp-readonly" || Boolean(selectedEndpoint?.readonlyOnly);

  const effectiveReadonly = readonlyOnly || isViewer || endpointForcesReadonly;

  const toggleScope = (scope: McpScope) => {
    if (effectiveReadonly) return;
    if (scope === McpScope.ADMIN && !isAdmin) return;
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const toggleServer = (serverId: string) => {
    setSelectedServers((prev) =>
      prev.includes(serverId)
        ? prev.filter((id) => id !== serverId)
        : [...prev, serverId],
    );
  };

  const toggleModule = (moduleId: string) => {
    setSelectedModules((prev) =>
      prev.includes(moduleId)
        ? prev.filter((id) => id !== moduleId)
        : [...prev, moduleId],
    );
  };

  const availableModulesForEndpoint = useMemo(() => {
    if (selectedProviderEndpoint) {
      return [];
    }
    if (selectedEndpoint && selectedEndpoint.providerIds.length > 0) {
      const allowed = new Set(selectedEndpoint.providerIds);
      const filtered = modules.filter((m) => allowed.has(m.id));
      return filtered.length > 1 ? filtered : [];
    }
    return modules.length > 1 ? modules : [];
  }, [modules, selectedEndpoint, selectedProviderEndpoint]);

  const advancedOverrideCount =
    (readonlyOnly && !endpointForcesReadonly ? 1 : 0) +
    (selectedModules.length > 0 ? 1 : 0);

  const openCreateModal = () => {
    setError(null);
    setReadonlyOnly(false);
    setSelectedModules([]);
    setShowAdvanced(false);
    setCreateModalOpen(true);
  };

  const handleEndpointChange = (nextSlug: string) => {
    setEndpointSlug(nextSlug);
    setSelectedModules([]);
    if (nextSlug === "mcp-readonly") {
      setReadonlyOnly(true);
      setSelectedScopes([McpScope.READ]);
      return;
    }
    const found = customEndpoints.find((e) => e.slug === nextSlug);
    if (found?.readonlyOnly) {
      setReadonlyOnly(true);
      setSelectedScopes([McpScope.READ]);
      return;
    }
    setReadonlyOnly(false);
  };

  const handleModeChange = (nextReadonly: boolean) => {
    setReadonlyOnly(nextReadonly);
    if (nextReadonly) {
      setSelectedScopes([McpScope.READ]);
    }
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const created = await apiRequest<CreateApiKeyResponse>("/api-keys", {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          scopes: effectiveReadonly ? [McpScope.READ] : selectedScopes,
          allowedServerIds: selectedServers,
          allowedModules: selectedModules,
          endpointSlug: endpointSlug || null,
          readonlyOnly: effectiveReadonly,
          expiresInDays,
        }),
      });
      setCreatedResult(created);
      setName("");
      setEndpointSlug("");
      setReadonlyOnly(false);
      setSelectedModules([]);
      setShowAdvanced(false);
      setCreateModalOpen(false);
      toast.success("API key generated", `${created.apiKey.name} is ready.`);
      await loadData(true);
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to create API key";
      setError(msg);
      toast.error("Failed to create key", msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokingTarget) return;
    setMutating(true);
    try {
      await apiRequest(`/api-keys/${revokingTarget.id}/revoke`, {
        method: "POST",
      });
      toast.success(
        "API key revoked",
        `${revokingTarget.name} can no longer authenticate.`,
      );
      setRevokingTarget(null);
      await loadData(true);
    } catch (err: unknown) {
      toast.error(
        "Revoke failed",
        err instanceof Error ? err.message : "Failed to revoke key",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingTarget) return;
    setMutating(true);
    try {
      await apiRequest(`/api-keys/${deletingTarget.id}`, { method: "DELETE" });
      toast.success("API key deleted", `${deletingTarget.name} removed.`);
      setDeletingTarget(null);
      await loadData(true);
    } catch (err: unknown) {
      toast.error(
        "Delete failed",
        err instanceof Error ? err.message : "Failed to delete key",
      );
    } finally {
      setMutating(false);
    }
  };

  const copyText = (id: string, value: string, label: string) => {
    void navigator.clipboard.writeText(value);
    setCopiedId(id);
    toast.success("Copied", label);
    window.setTimeout(() => setCopiedId(null), 1500);
  };

  const createdSnippet = useMemo(() => {
    if (!createdResult) return "";
    const baseOrigin = (config?.issuerUrl || window.location.origin).replace(
      /\/+$/,
      "",
    );
    const boundSlug = createdResult.apiKey.endpointSlug;
    let endpoint: string;
    const matchedCustomEp = boundSlug
      ? customEndpoints.find((e) => e.slug === boundSlug)
      : null;
    if (matchedCustomEp?.customDomainUrls?.[0]) {
      endpoint = matchedCustomEp.customDomainUrls[0];
    } else if (
      boundSlug &&
      boundSlug !== "mcp" &&
      boundSlug !== "mcp-readonly"
    ) {
      endpoint = `${baseOrigin}/mcp/${boundSlug}`;
    } else if (
      boundSlug === "mcp-readonly" ||
      createdResult.apiKey.readonlyOnly
    ) {
      endpoint = config?.mcpReadonlyEndpoint || `${baseOrigin}/mcp-readonly`;
    } else {
      endpoint = config?.mcpEndpoint || `${baseOrigin}/mcp`;
    }

    const serverKey =
      boundSlug && boundSlug !== "mcp" && boundSlug !== "mcp-readonly"
        ? `privatemcp-${boundSlug}`
        : "privatemcp";

    return JSON.stringify(
      {
        mcpServers: {
          [serverKey]: {
            url: endpoint,
            headers: {
              Authorization: `Bearer ${createdResult.secret}`,
            },
          },
        },
      },
      null,
      2,
    );
  }, [createdResult, config, customEndpoints]);

  const showServerPicker =
    (!selectedEndpoint ||
      selectedEndpoint.providerIds.length === 0 ||
      selectedEndpoint.providerIds.includes("server-ops")) &&
    (!endpointSlug ||
      endpointSlug === "mcp" ||
      endpointSlug === "mcp-readonly" ||
      endpointSlug === "server-ops" ||
      Boolean(selectedEndpoint)) &&
    (selectedModules.length === 0 || selectedModules.includes("server-ops"));

  const mcpBaseUrl = config?.mcpEndpoint || `${window.location.origin}/mcp`;

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      {/* Sub-header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="success">
            {activeCount} active {activeCount === 1 ? "key" : "keys"}
          </Badge>
          <Badge variant="default">
            {keys.length} total {keys.length === 1 ? "record" : "records"}
          </Badge>
        </div>

        <Button size="sm" onClick={openCreateModal}>
          <Plus className="h-3.5 w-3.5" />
          <span>Generate API Key</span>
        </Button>
      </div>

      {/* Integration Info Callout */}
      <Card className="p-4 border-accent-border bg-accent-subtle/30">
        <div className="flex items-start gap-3">
          <Terminal className="h-5 w-5 text-accent shrink-0 mt-0.5" />
          <div className="text-xs space-y-1.5 min-w-0">
            <p className="font-semibold text-content-primary">
              Using API Keys with Local MCP Clients
            </p>
            <p className="text-content-secondary">
              Send your key via{" "}
              <code className="font-mono text-content-primary">
                Authorization: Bearer pmcp_k_...
              </code>{" "}
              or{" "}
              <code className="font-mono text-content-primary">X-API-Key</code>{" "}
              against any authorized endpoint:
            </p>
            <code className="inline-block max-w-full overflow-x-auto px-2.5 py-1 rounded-lg bg-canvas border border-border-default font-mono text-[11px] text-accent select-all">
              curl -H &quot;Authorization: Bearer pmcp_k_...&quot; {mcpBaseUrl}
            </code>
          </div>
        </div>
      </Card>

      {/* Existing Keys List */}
      <Card variant="elevated" className="overflow-hidden p-0">
        {loading && keys.length === 0 ? (
          <div className="p-6 space-y-3">
            <Skeleton className="h-14 w-full rounded-xl" />
            <Skeleton className="h-14 w-full rounded-xl" />
          </div>
        ) : keys.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Key className="h-6 w-6" />}
              title="No API keys generated"
              description="Create an API key to connect local MCP clients, IDEs, or scripts without browser OAuth."
              actionLabel="Generate API Key"
              onAction={openCreateModal}
            />
          </div>
        ) : (
          <div className="divide-y divide-border-subtle">
            {keys.map((key) => {
              const isRevoked = key.revokedAt !== null;
              const isExpired =
                key.expiresAt !== null && key.expiresAt < Date.now();
              const isActive = !isRevoked && !isExpired;

              return (
                <div
                  key={key.id}
                  className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 text-xs hover:bg-surface-hover/40 transition-colors"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm text-content-primary">
                        {key.name}
                      </span>
                      <code className="rounded-md bg-muted px-2 py-0.5 font-mono text-[11px] text-content-secondary border border-border-subtle">
                        {key.keyPrefix}
                      </code>
                      <Badge
                        variant={
                          isActive ? "success" : isRevoked ? "danger" : "default"
                        }
                      >
                        {isActive ? "Active" : isRevoked ? "Revoked" : "Expired"}
                      </Badge>
                      <Badge variant={key.readonlyOnly ? "info" : "warning"}>
                        {key.endpointSlug &&
                        key.endpointSlug !== "mcp" &&
                        key.endpointSlug !== "mcp-readonly"
                          ? `/mcp/${key.endpointSlug}`
                          : key.readonlyOnly
                            ? "/mcp-readonly"
                            : "/mcp"}
                      </Badge>
                      {key.scopes.map((sc) => (
                        <Badge key={sc} variant="accent">
                          {sc}
                        </Badge>
                      ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-content-muted">
                      <span>
                        Owner: {key.userName} ({key.userEmail || key.userId})
                      </span>
                      <span>·</span>
                      <span className="inline-flex items-center gap-1">
                        <Blocks className="h-3 w-3" />
                        {key.allowedModules.length === 0
                          ? "All modules"
                          : key.allowedModules.join(", ")}
                      </span>
                      <span>·</span>
                      <span>{key.allowedServerIds.length} server(s)</span>
                      <span>·</span>
                      <span>
                        {key.expiresAt
                          ? `Expires ${new Date(key.expiresAt).toLocaleDateString()}`
                          : "No expiry"}
                      </span>
                      <span>·</span>
                      <span>
                        Last used {formatRelativeTime(key.lastUsedAt)}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {isActive && (
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => setRevokingTarget(key)}
                      >
                        <Ban className="h-3.5 w-3.5" />
                        <span>Revoke</span>
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Delete ${key.name}`}
                      onClick={() => setDeletingTarget(key)}
                      className="h-8 w-8 text-content-muted hover:text-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* Generate New API Key Modal */}
      <Modal
        isOpen={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        title="Generate API Key"
        description="Create a revocable key with endpoint, provider, server, and scope limits."
        maxWidth="2xl"
      >
        <form onSubmit={handleCreate} className="space-y-5">
          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Input
              id="api-key-name"
              name="name"
              label="Key Name / Identifier"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Dev Laptop, Local IDE, CI Runner"
              autoFocus
              required
            />

            <div className="space-y-1.5">
              <label
                htmlFor="api-key-expiry"
                className="block text-xs font-medium text-content-secondary"
              >
                Expiration
              </label>
              <select
                id="api-key-expiry"
                name="expiresInDays"
                value={expiresInDays === null ? "never" : String(expiresInDays)}
                onChange={(e) =>
                  setExpiresInDays(
                    e.target.value === "never" ? null : Number(e.target.value),
                  )
                }
                className="w-full rounded-[14px] border border-border-default bg-surface px-3.5 py-2.5 text-sm text-content-primary outline-none transition-colors focus:border-accent"
              >
                {EXPIRY_OPTIONS.map((opt) => (
                  <option
                    key={opt.label}
                    value={opt.days === null ? "never" : String(opt.days)}
                  >
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="api-key-endpoint"
              className="block text-xs font-medium text-content-secondary"
            >
              Target Endpoint
            </label>
            <select
              id="api-key-endpoint"
              value={endpointSlug}
              onChange={(e) => handleEndpointChange(e.target.value)}
              className="w-full rounded-[14px] border border-border-default bg-surface px-3.5 py-2.5 text-sm text-content-primary outline-none transition-colors focus:border-accent"
            >
              <optgroup label="Global Defaults">
                <option value="">Any Endpoint (All enabled endpoints)</option>
                <option value="mcp">Global Full Access (/mcp)</option>
                <option value="mcp-readonly">
                  Global Read-Only (/mcp-readonly)
                </option>
              </optgroup>
              {customEndpoints.length > 0 && (
                <optgroup label="Custom Endpoints">
                  {customEndpoints.map((ep) => (
                    <option key={ep.id} value={ep.slug}>
                      {ep.name} (/mcp/{ep.slug}
                      {ep.readonlyOnly ? " · Read-Only" : ""} · {ep.toolCount}{" "}
                      tools)
                    </option>
                  ))}
                </optgroup>
              )}
              {providerEndpoints.length > 0 && (
                <optgroup label="Provider Endpoints">
                  {providerEndpoints.map((pe) => (
                    <option key={`auto-${pe.slug}`} value={pe.slug}>
                      {pe.name} (/mcp/{pe.slug} · {pe.toolCount} tools)
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            <p className="text-[11px] text-content-muted">
              {endpointForcesReadonly
                ? "This endpoint enforces Read-Only mode (mcp:read only)."
                : "Restricts this key to a single endpoint (and its custom domains) and sets the URL in the generated client config."}
            </p>
          </div>

          {/* Permission Scopes */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                Permission Scopes
              </div>
              {effectiveReadonly && (
                <Badge variant="info">Read-Only Locked</Badge>
              )}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {(Object.keys(SCOPE_META) as McpScope[]).map((scope) => {
                const meta = SCOPE_META[scope];
                const effectiveChecked = effectiveReadonly
                  ? scope === McpScope.READ
                  : selectedScopes.includes(scope);
                const disabled =
                  effectiveReadonly ||
                  (scope === McpScope.ADMIN && !isAdmin);

                return (
                  <button
                    key={scope}
                    type="button"
                    disabled={disabled}
                    onClick={() => toggleScope(scope)}
                    className={cn(
                      "flex items-start gap-2.5 rounded-2xl border px-3.5 py-2.5 text-left transition-colors disabled:opacity-45 cursor-pointer",
                      effectiveChecked
                        ? "border-accent-border bg-accent-subtle/60"
                        : "border-border-default bg-surface hover:border-border-hover",
                    )}
                  >
                    {effectiveChecked ? (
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

          {/* Server Selection (shown only when target endpoint includes server-ops) */}
          {showServerPicker && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                  Authorized Servers ({selectedServers.length}/{servers.length})
                </div>
                <button
                  type="button"
                  onClick={() =>
                    setSelectedServers(
                      selectedServers.length === servers.length
                        ? []
                        : servers.map((s) => s.id),
                    )
                  }
                  className="text-xs font-medium text-accent hover:underline cursor-pointer"
                >
                  {selectedServers.length === servers.length
                    ? "Clear all"
                    : "Select all"}
                </button>
              </div>
              <div className="max-h-40 space-y-1.5 overflow-y-auto rounded-2xl border border-border-default bg-canvas p-2">
                {servers.length === 0 ? (
                  <div className="p-3 text-center text-xs text-content-muted">
                    No servers registered yet.
                  </div>
                ) : (
                  servers.map((srv) => {
                    const checked = selectedServers.includes(srv.id);
                    return (
                      <button
                        key={srv.id}
                        type="button"
                        onClick={() => toggleServer(srv.id)}
                        className="flex w-full items-center justify-between rounded-xl border border-border-subtle bg-surface px-3 py-2 text-left transition-colors hover:border-border-hover cursor-pointer"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          {checked ? (
                            <CheckSquare className="h-4 w-4 shrink-0 text-accent" />
                          ) : (
                            <Square className="h-4 w-4 shrink-0 text-content-muted" />
                          )}
                          <Server className="h-4 w-4 shrink-0 text-content-secondary" />
                          <div className="min-w-0">
                            <div className="truncate text-xs font-medium text-content-primary">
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

          {/* Collapsible Advanced Restrictions */}
          {(!endpointForcesReadonly ||
            availableModulesForEndpoint.length > 0) && (
            <div className="rounded-2xl border border-border-subtle bg-canvas/60">
              <button
                type="button"
                onClick={() => setShowAdvanced((v) => !v)}
                className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-surface-hover/50 rounded-2xl cursor-pointer"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <SlidersHorizontal className="h-3.5 w-3.5 shrink-0 text-content-muted" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-content-primary">
                        Advanced Restrictions
                      </span>
                      {advancedOverrideCount > 0 && (
                        <Badge variant="accent">
                          {advancedOverrideCount} active
                        </Badge>
                      )}
                    </div>
                    <p className="text-[11px] text-content-muted truncate">
                      Optional read-only override or per-key provider filter
                    </p>
                  </div>
                </div>
                {showAdvanced ? (
                  <ChevronDown className="h-4 w-4 shrink-0 text-content-muted" />
                ) : (
                  <ChevronRight className="h-4 w-4 shrink-0 text-content-muted" />
                )}
              </button>

              {showAdvanced && (
                <div className="space-y-4 border-t border-border-subtle px-3.5 py-3.5">
                  {!endpointForcesReadonly && (
                    <label className="flex items-start justify-between gap-3 rounded-xl border border-border-default bg-surface px-3.5 py-2.5 text-xs cursor-pointer">
                      <div className="min-w-0">
                        <div className="font-semibold text-content-primary">
                          Force Read-Only Mode
                        </div>
                        <p className="mt-0.5 text-[11px] text-content-muted">
                          Locks this key to{" "}
                          <code className="font-mono">mcp:read</code> and blocks
                          non-read-only endpoints when unbound.
                        </p>
                      </div>
                      <input
                        type="checkbox"
                        checked={readonlyOnly || isViewer}
                        disabled={isViewer}
                        onChange={(e) => handleModeChange(e.target.checked)}
                        className="mt-0.5 h-4 w-4 accent-accent cursor-pointer"
                      />
                    </label>
                  )}

                  {availableModulesForEndpoint.length > 0 && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                          Narrow Allowed Providers (
                          {selectedModules.length === 0
                            ? "All in endpoint"
                            : `${selectedModules.length}/${availableModulesForEndpoint.length}`}
                          )
                        </div>
                        {selectedModules.length > 0 && (
                          <button
                            type="button"
                            onClick={() => setSelectedModules([])}
                            className="text-xs font-medium text-accent hover:underline cursor-pointer"
                          >
                            Reset to all
                          </button>
                        )}
                      </div>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        {availableModulesForEndpoint.map((mod) => {
                          const checked = selectedModules.includes(mod.id);
                          return (
                            <button
                              key={mod.id}
                              type="button"
                              onClick={() => toggleModule(mod.id)}
                              className={cn(
                                "flex items-start gap-2.5 rounded-xl border px-3 py-2 text-left transition-colors cursor-pointer",
                                checked
                                  ? "border-accent bg-accent-subtle"
                                  : "border-border-default bg-surface hover:border-border-hover",
                              )}
                            >
                              {checked ? (
                                <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                              ) : (
                                <Square className="mt-0.5 h-4 w-4 shrink-0 text-content-muted" />
                              )}
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center gap-2">
                                  <span className="text-xs font-semibold text-content-primary">
                                    {mod.name}
                                  </span>
                                  <Badge variant="default">
                                    {mod.toolCount} tools
                                  </Badge>
                                </div>
                                <p className="mt-0.5 line-clamp-1 text-[11px] text-content-muted">
                                  {mod.description}
                                </p>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {!effectiveReadonly &&
            (selectedScopes.includes(McpScope.EXEC) ||
              selectedScopes.includes(McpScope.ADMIN)) && (
              <div className="flex items-start gap-2 rounded-2xl border border-warning-border bg-warning-subtle px-3.5 py-2.5 text-xs text-warning">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  This API key allows shell execution on the selected servers.
                  Every call is logged and the key can be revoked immediately.
                </span>
              </div>
            )}

          <div className="flex justify-end gap-2 border-t border-border-subtle pt-4">
            <Button
              type="button"
              variant="ghost"
              onClick={() => setCreateModalOpen(false)}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              isLoading={submitting}
              disabled={
                !name.trim() ||
                (!effectiveReadonly && selectedScopes.length === 0)
              }
            >
              <Key className="h-3.5 w-3.5" />
              <span>Generate Key</span>
            </Button>
          </div>
        </form>
      </Modal>

      {/* One-Time Secret Display Modal */}
      <Modal
        isOpen={Boolean(createdResult)}
        onClose={() => setCreatedResult(null)}
        title="API Key Generated"
        description={createdResult?.apiKey.name}
        maxWidth="xl"
      >
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-2xl border border-warning-border bg-warning-subtle p-3.5 text-xs text-warning">
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
            <p>
              Please copy your API key now. For your security, this full secret
              will <strong>never be shown again</strong>.
            </p>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-content-secondary">
              Secret API Key
            </label>
            <div className="flex items-center gap-2">
              <input
                type="text"
                readOnly
                value={createdResult?.secret ?? ""}
                className="w-full h-10 rounded-[14px] border border-border-default bg-canvas px-3.5 font-mono text-xs text-content-primary select-all"
              />
              <Button
                type="button"
                variant={copiedId === "secret" ? "primary" : "outline"}
                size="sm"
                onClick={() =>
                  createdResult &&
                  copyText(
                    "secret",
                    createdResult.secret,
                    "API key copied to clipboard.",
                  )
                }
              >
                {copiedId === "secret" ? (
                  <Check className="h-4 w-4" />
                ) : (
                  <Copy className="h-4 w-4" />
                )}
                <span>{copiedId === "secret" ? "Copied" : "Copy"}</span>
              </Button>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                MCP Client Config (JSON)
              </span>
              <Button
                variant="ghost"
                size="sm"
                onClick={() =>
                  copyText(
                    "snippet",
                    createdSnippet,
                    "Client JSON config copied.",
                  )
                }
              >
                {copiedId === "snippet" ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-success" />
                    <span>Copied JSON</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy JSON</span>
                  </>
                )}
              </Button>
            </div>
            <pre className="overflow-x-auto rounded-2xl border border-border-subtle bg-canvas p-3.5 font-mono text-[11px] leading-relaxed text-content-secondary">
              {createdSnippet}
            </pre>
          </div>

          <div className="flex justify-end border-t border-border-subtle pt-4">
            <Button variant="primary" onClick={() => setCreatedResult(null)}>
              Done
            </Button>
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        isOpen={Boolean(revokingTarget)}
        onClose={() => setRevokingTarget(null)}
        onConfirm={() => void handleConfirmRevoke()}
        title="Revoke API Key"
        description={`Revoke "${revokingTarget?.name ?? ""}"? Any MCP client or script using this key will immediately lose access.`}
        confirmLabel="Revoke Key"
        isDestructive
        isLoading={mutating}
      />

      <ConfirmDialog
        isOpen={Boolean(deletingTarget)}
        onClose={() => setDeletingTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete API Key Record"
        description={`Permanently delete "${deletingTarget?.name ?? ""}" from your records?`}
        confirmLabel="Delete Record"
        isDestructive
        isLoading={mutating}
      />
    </div>
  );
}
