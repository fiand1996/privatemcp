import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  CheckCircle2,
  Globe,
  RefreshCw,
  Save,
  ShieldAlert,
  Terminal,
  Wrench,
  XCircle,
} from "lucide-react";
import {
  MCP_SCOPES,
  McpProviderKind,
  McpScope,
  ProviderStatus,
  SseEventType,
  UserRole,
  type SyncProviderResult,
  type UpstreamProviderDetail,
  type UpstreamToolPolicy,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useAuth } from "../../context/AuthContext";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { SearchInput } from "../../common/components/ui/SearchInput";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";

export function ProviderDetailView() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const isAdmin = user?.role === UserRole.ADMIN;

  const [detail, setDetail] = useState<UpstreamProviderDetail | null>(null);
  const [draftPolicies, setDraftPolicies] = useState<
    Record<string, UpstreamToolPolicy>
  >({});
  const [dirty, setDirty] = useState(false);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [search, setSearch] = useState("");
  const [feedback, setFeedback] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  const hydratePolicies = (prov: UpstreamProviderDetail) => {
    const map: Record<string, UpstreamToolPolicy> = {};
    for (const tool of prov.tools) {
      map[tool.originalName] = { ...tool.policy };
    }
    setDraftPolicies(map);
    setDirty(false);
  };

  const loadDetail = useCallback(
    async (silent = false) => {
      if (!id) return;
      if (!silent) setLoading(true);
      try {
        const res = await apiRequest<UpstreamProviderDetail>(
          `/providers/${id}`,
        );
        setDetail(res);
        hydratePolicies(res);
      } catch (err: unknown) {
        setFeedback({
          ok: false,
          message:
            err instanceof Error ? err.message : "Failed to load provider",
        });
      } finally {
        setLoading(false);
      }
    },
    [id],
  );

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  useSSE({
    [SseEventType.PROVIDER_UPDATED]: () => {
      if (!dirty) void loadDetail(true);
    },
  });

  const handleSync = async () => {
    if (!id) return;
    setSyncing(true);
    setFeedback(null);
    try {
      const res = await apiRequest<SyncProviderResult>(
        `/providers/${id}/sync`,
        { method: "POST" },
      );
      setDetail(res.provider);
      hydratePolicies(res.provider);
      const message = res.ok
        ? `Discovered ${res.discoveredCount} tool(s) in ${res.latencyMs}ms.`
        : res.error || "Sync failed";
      setFeedback({ ok: res.ok, message });
      if (res.ok) {
        toast.success("Tools synced", message);
      } else {
        toast.error("Sync failed", message);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Sync failed";
      setFeedback({ ok: false, message: msg });
      toast.error("Sync failed", msg);
    } finally {
      setSyncing(false);
    }
  };

  const updateToolPolicy = (
    toolName: string,
    patch: Partial<UpstreamToolPolicy>,
  ) => {
    setDraftPolicies((prev) => {
      const current = prev[toolName] ?? {
        enabled: true,
        requiredScope: McpScope.WRITE,
        readonlyAllowed: false,
      };
      return {
        ...prev,
        [toolName]: { ...current, ...patch },
      };
    });
    setDirty(true);
  };

  const handleSavePolicies = async () => {
    if (!id) return;
    setSaving(true);
    setFeedback(null);
    try {
      const updated = await apiRequest<UpstreamProviderDetail>(
        `/providers/${id}/tools`,
        {
          method: "PATCH",
          body: JSON.stringify({ policies: draftPolicies }),
        },
      );
      setDetail(updated);
      hydratePolicies(updated);
      setFeedback({ ok: true, message: "Tool policies saved successfully." });
      toast.success("Policies saved", "Per-tool policies updated.");
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to save tool policies";
      setFeedback({ ok: false, message: msg });
      toast.error("Save failed", msg);
    } finally {
      setSaving(false);
    }
  };

  const filteredTools = useMemo(() => {
    if (!detail) return [];
    const q = search.trim().toLowerCase();
    if (!q) return detail.tools;
    return detail.tools.filter(
      (t) =>
        t.originalName.toLowerCase().includes(q) ||
        t.exposedName.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q),
    );
  }, [detail, search]);

  if (loading && !detail) {
    return (
      <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-5">
        <Skeleton className="h-8 w-48 rounded-xl" />
        <Skeleton className="h-32 w-full rounded-2xl" />
        <Skeleton className="h-64 w-full rounded-2xl" />
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8">
        <EmptyState
          icon={<Globe className="h-6 w-6" />}
          title="Provider not found"
          description={
            feedback?.message || "This upstream provider no longer exists."
          }
          actionLabel="Back to Providers"
          onAction={() => navigate("/providers")}
        />
      </div>
    );
  }

  const isStdio = detail.kind === McpProviderKind.UPSTREAM_STDIO;
  const statusVariant =
    detail.status === ProviderStatus.ONLINE
      ? "success"
      : detail.status === ProviderStatus.ERROR
        ? "danger"
        : "default";

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      {/* Breadcrumb & Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/providers"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-content-secondary transition-colors hover:text-accent"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to Providers</span>
          <span className="text-content-muted">/</span>
          <code className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-[11px] text-content-primary">
            {detail.slug}
          </code>
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              navigate(`/tools?module=${encodeURIComponent(detail.slug)}`)
            }
          >
            <Wrench className="h-3.5 w-3.5" />
            <span>View in Tools</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            disabled={syncing}
            onClick={() => void handleSync()}
          >
            <RefreshCw className={cn("h-3.5 w-3.5", syncing && "animate-spin")} />
            <span>Sync Tools</span>
          </Button>
          {isAdmin && (
            <Button
              size="sm"
              disabled={!dirty}
              isLoading={saving}
              onClick={() => void handleSavePolicies()}
            >
              <Save className="h-3.5 w-3.5" />
              <span>Save Policies</span>
            </Button>
          )}
        </div>
      </div>

      {/* Overview Card */}
      <Card className="space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-accent-border bg-accent-subtle text-accent">
              {isStdio ? (
                <Terminal className="h-5 w-5" />
              ) : (
                <Globe className="h-5 w-5" />
              )}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-content-primary">
                  {detail.name}
                </h1>
                <Badge variant={statusVariant}>{detail.status}</Badge>
                <Badge variant="info">{detail.transport}</Badge>
                <Badge variant="default">
                  prefix: {detail.toolPrefix} ({detail.prefixMode})
                </Badge>
              </div>
              <div className="mt-1 truncate font-mono text-xs text-content-muted">
                {isStdio
                  ? `${detail.command} ${detail.args.join(" ")}`.trim()
                  : detail.url}
              </div>
            </div>
          </div>

          <div className="text-right text-xs text-content-muted">
            <div className="font-semibold text-content-primary">
              {detail.enabledToolCount} / {detail.toolCount} tools enabled
            </div>
            <div className="mt-0.5 text-[11px]">
              {detail.lastSyncedAt
                ? `Last synced ${formatRelativeTime(detail.lastSyncedAt)}`
                : "Not synced yet"}
            </div>
          </div>
        </div>

        {feedback && (
          <div
            className={cn(
              "flex items-center gap-2 rounded-xl border px-3.5 py-2.5 text-xs",
              feedback.ok
                ? "border-success-border bg-success-subtle text-success"
                : "border-danger-border bg-danger-subtle text-danger",
            )}
          >
            {feedback.ok ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <XCircle className="h-4 w-4 shrink-0" />
            )}
            <span>{feedback.message}</span>
          </div>
        )}
      </Card>

      {/* Tool Policies Card */}
      <Card className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-content-primary">
              Tool Policies ({detail.tools.length})
            </h2>
            <p className="mt-0.5 text-xs text-content-muted">
              Control which upstream tools are exposed, their required OAuth/API
              key scope, and whether they are permitted on{" "}
              <code className="font-mono">/mcp-readonly</code>.
            </p>
          </div>

          <SearchInput
            id="provider-tools-search"
            name="providerToolsSearch"
            aria-label="Filter provider tools"
            value={search}
            onChange={setSearch}
            placeholder="Filter tools..."
            wrapperClassName="w-full sm:w-64"
          />
        </div>

        {detail.tools.length === 0 ? (
          <EmptyState
            icon={<Wrench className="h-6 w-6" />}
            title="No tools discovered yet"
            description="Click 'Sync Tools' above to connect to the upstream MCP server and load its tools."
            actionLabel="Sync Tools Now"
            onAction={() => void handleSync()}
          />
        ) : (
          <div className="divide-y divide-border-subtle rounded-2xl border border-border-subtle bg-canvas/50 overflow-hidden">
            {filteredTools.map((tool) => {
              const policy = draftPolicies[tool.originalName] ?? tool.policy;
              return (
                <div
                  key={tool.originalName}
                  className={cn(
                    "flex flex-wrap items-center justify-between gap-4 px-4 py-3 text-xs transition-colors hover:bg-surface-hover/50",
                    !policy.enabled && "opacity-55",
                  )}
                >
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <input
                      type="checkbox"
                      name={`enable-${tool.originalName}`}
                      aria-label={`Enable ${tool.originalName}`}
                      disabled={!isAdmin}
                      checked={policy.enabled}
                      onChange={(e) =>
                        updateToolPolicy(tool.originalName, {
                          enabled: e.target.checked,
                        })
                      }
                      className="mt-1 h-4 w-4 rounded border-border-default accent-accent cursor-pointer"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <code className="font-mono font-semibold text-content-primary">
                          {tool.exposedName}
                        </code>
                        {tool.exposedName !== tool.originalName && (
                          <span className="font-mono text-[10px] text-content-muted">
                            ({tool.originalName})
                          </span>
                        )}
                        {tool.readOnlyHint && (
                          <Badge variant="info">readOnlyHint</Badge>
                        )}
                        {tool.destructiveHint && (
                          <Badge variant="danger">
                            <ShieldAlert className="h-3 w-3" />
                            destructiveHint
                          </Badge>
                        )}
                      </div>
                      <p className="mt-0.5 text-[11px] text-content-muted">
                        {tool.description || "No description provided"}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-3">
                    <select
                      name={`scope-${tool.originalName}`}
                      aria-label={`Scope for ${tool.originalName}`}
                      disabled={!isAdmin || !policy.enabled}
                      value={policy.requiredScope}
                      onChange={(e) =>
                        updateToolPolicy(tool.originalName, {
                          requiredScope: e.target.value as McpScope,
                        })
                      }
                      className="h-8 rounded-xl border border-border-default bg-surface px-2.5 text-xs text-content-primary outline-none focus:border-accent disabled:opacity-50"
                    >
                      {MCP_SCOPES.map((sc) => (
                        <option key={sc} value={sc}>
                          {sc}
                        </option>
                      ))}
                    </select>

                    <label className="inline-flex items-center gap-1.5 text-[11px] text-content-secondary cursor-pointer">
                      <input
                        type="checkbox"
                        name={`readonly-${tool.originalName}`}
                        disabled={!isAdmin || !policy.enabled}
                        checked={policy.readonlyAllowed}
                        onChange={(e) =>
                          updateToolPolicy(tool.originalName, {
                            readonlyAllowed: e.target.checked,
                          })
                        }
                        className="rounded border-border-default accent-accent"
                      />
                      <span>Read-Only OK</span>
                    </label>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* Stdio Stderr Logs */}
      {isStdio && (
        <Card className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-content-muted">
              Stdio Logs (stderr)
            </h2>
            <Badge variant="default">{detail.stderrTail.length} lines</Badge>
          </div>
          {detail.stderrTail.length === 0 ? (
            <p className="text-xs text-content-muted">
              No stderr output captured yet for this stdio process.
            </p>
          ) : (
            <pre className="max-h-56 overflow-auto rounded-2xl border border-border-subtle bg-canvas p-3.5 font-mono text-[11px] leading-relaxed text-content-secondary">
              {detail.stderrTail.join("\n")}
            </pre>
          )}
        </Card>
      )}
    </div>
  );
}
