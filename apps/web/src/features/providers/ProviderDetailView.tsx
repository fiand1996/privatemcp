import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCheck,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Globe,
  KeyRound,
  LogOut,
  Play,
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
  ToolDriftChangeKind,
  UpstreamAuthType,
  UpstreamOAuthStatus,
  UpstreamToolReviewStatus,
  UserRole,
  type SyncProviderResult,
  type UpstreamOAuthAuthorizeResponse,
  type UpstreamProviderDetail,
  type UpstreamProviderToolItem,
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
import {
  ToolPlaygroundModal,
  type PlaygroundToolTarget,
} from "../tools/ToolPlaygroundModal";

type ReviewFilter = "all" | "needs_review" | "drifted" | "pending";

function formatDriftFieldLabel(kind: ToolDriftChangeKind): string {
  switch (kind) {
    case ToolDriftChangeKind.TITLE:
      return "title";
    case ToolDriftChangeKind.DESCRIPTION:
      return "description";
    case ToolDriftChangeKind.INPUT_SCHEMA:
      return "input schema";
    case ToolDriftChangeKind.ANNOTATIONS:
      return "annotations";
  }
}

function formatJsonBlock(value: unknown): string {
  try {
    return JSON.stringify(value ?? {}, null, 2);
  } catch {
    return String(value);
  }
}

function formatTokenExpiry(expiresAt: number | null): string {
  if (!expiresAt) return "No expiry";
  const diffSec = Math.round((expiresAt - Date.now()) / 1000);
  if (diffSec <= 0) return `Expired ${formatRelativeTime(expiresAt)}`;
  if (diffSec < 60) return `Expires in ${diffSec}s`;
  const mins = Math.round(diffSec / 60);
  if (mins < 60) return `Expires in ${mins}m`;
  const hours = Math.round(mins / 60);
  if (hours < 48) return `Expires in ${hours}h`;
  return `Expires in ${Math.round(hours / 24)}d`;
}

function getOAuthStatusBadge(status: UpstreamOAuthStatus): {
  label: string;
  variant: "success" | "warning" | "danger" | "default";
} {
  switch (status) {
    case UpstreamOAuthStatus.CONNECTED:
      return { label: "Connected", variant: "success" };
    case UpstreamOAuthStatus.PENDING_AUTHORIZATION:
      return { label: "Authorization required", variant: "warning" };
    case UpstreamOAuthStatus.EXPIRED:
      return { label: "Expired — reconnect required", variant: "danger" };
    case UpstreamOAuthStatus.ERROR:
      return { label: "Error", variant: "danger" };
    default:
      return { label: "Not configured", variant: "default" };
  }
}

export function ProviderDetailView() {
  const { id } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const { user } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const isAdmin = user?.role === UserRole.ADMIN;
  const canTest =
    user?.role === UserRole.ADMIN || user?.role === UserRole.OPERATOR;

  const [detail, setDetail] = useState<UpstreamProviderDetail | null>(null);
  const [testingTool, setTestingTool] = useState<PlaygroundToolTarget | null>(
    null,
  );
  const [draftPolicies, setDraftPolicies] = useState<
    Record<string, UpstreamToolPolicy>
  >({});
  const [dirty, setDirty] = useState(false);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [updatingMode, setUpdatingMode] = useState(false);
  const [authorizingOAuth, setAuthorizingOAuth] = useState(false);
  const [disconnectingOAuth, setDisconnectingOAuth] = useState(false);
  const [approvingKey, setApprovingKey] = useState<string | null>(null);
  const [expandedDiffs, setExpandedDiffs] = useState<Record<string, boolean>>(
    {},
  );
  const [reviewFilter, setReviewFilter] = useState<ReviewFilter>("all");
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

  useEffect(() => {
    if (!id) return;
    const oauthState = searchParams.get("oauth");
    if (!oauthState) return;
    const oauthErr = searchParams.get("oauth_error");
    if (oauthState === "connected") {
      setFeedback({
        ok: true,
        message: "Upstream OAuth 2.1 authorization succeeded. Click Sync Tools to load tools.",
      });
      toast.success(
        "OAuth connected",
        "Upstream provider authorized successfully.",
      );
    } else if (oauthState === "error") {
      const errMsg =
        oauthErr === "upstream_denied"
          ? "Upstream authorization was denied."
          : oauthErr === "token_exchange_failed"
            ? "Token exchange failed at the upstream OAuth server."
            : "Upstream OAuth authorization failed.";
      setFeedback({ ok: false, message: errMsg });
      toast.error("OAuth failed", errMsg);
    }
    navigate(`/providers/${id}`, { replace: true });
  }, [id, navigate, searchParams, toast]);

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
      const extras: string[] = [];
      if (res.newToolCount > 0) extras.push(`${res.newToolCount} new`);
      if (res.driftedTools.length > 0)
        extras.push(`${res.driftedTools.length} drifted`);
      if (res.removedToolCount > 0)
        extras.push(`${res.removedToolCount} removed`);
      const suffix = extras.length > 0 ? ` (${extras.join(", ")})` : "";
      const message = res.ok
        ? `Discovered ${res.discoveredCount} tool(s)${suffix} in ${res.latencyMs}ms.`
        : res.error || "Sync failed";
      setFeedback({ ok: res.ok, message });
      if (res.ok) {
        if (res.driftedTools.length > 0) {
          toast.warning("Tool drift detected", message);
        } else {
          toast.success("Tools synced", message);
        }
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

  const handleToggleAutoEnable = async (nextValue: boolean) => {
    if (!id) return;
    setUpdatingMode(true);
    try {
      const updated = await apiRequest<UpstreamProviderDetail>(
        `/providers/${id}`,
        {
          method: "PATCH",
          body: JSON.stringify({ autoEnableNewTools: nextValue }),
        },
      );
      setDetail(updated);
      toast.info(
        nextValue ? "Auto-enable enabled" : "Manual approval enabled",
        nextValue
          ? "Newly discovered tools will be enabled automatically on sync."
          : "New tools will start pending approval and drifted tools will pause on sync.",
      );
    } catch (err: unknown) {
      toast.error(
        "Update failed",
        err instanceof Error ? err.message : "Could not update provider mode",
      );
    } finally {
      setUpdatingMode(false);
    }
  };

  const handleAuthorizeOAuth = async () => {
    if (!id) return;
    setAuthorizingOAuth(true);
    setFeedback(null);
    try {
      const res = await apiRequest<UpstreamOAuthAuthorizeResponse>(
        `/providers/${id}/oauth/authorize`,
        { method: "POST" },
      );
      window.location.assign(res.authorizeUrl);
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : "Could not start upstream OAuth authorization";
      setFeedback({ ok: false, message: msg });
      toast.error("Authorization failed", msg);
      setAuthorizingOAuth(false);
    }
  };

  const handleDisconnectOAuth = async () => {
    if (!id) return;
    setDisconnectingOAuth(true);
    setFeedback(null);
    try {
      const updated = await apiRequest<UpstreamProviderDetail>(
        `/providers/${id}/oauth/disconnect`,
        { method: "POST" },
      );
      setDetail(updated);
      setFeedback({
        ok: true,
        message: "Stored upstream OAuth tokens cleared.",
      });
      toast.info("OAuth disconnected", "Stored OAuth tokens were cleared.");
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : "Could not disconnect upstream OAuth";
      setFeedback({ ok: false, message: msg });
      toast.error("Disconnect failed", msg);
    } finally {
      setDisconnectingOAuth(false);
    }
  };

  const handleApproveTools = async (params: {
    toolNames?: string[];
    approveAll?: boolean;
  }) => {
    if (!id) return;
    const key = params.approveAll
      ? "__all__"
      : (params.toolNames?.[0] ?? "__selected__");
    setApprovingKey(key);
    setFeedback(null);
    try {
      const updated = await apiRequest<UpstreamProviderDetail>(
        `/providers/${id}/tools/approve`,
        {
          method: "POST",
          body: JSON.stringify({
            ...params,
            enable: true,
          }),
        },
      );
      setDetail(updated);
      if (params.approveAll || !dirty) {
        hydratePolicies(updated);
      } else if (params.toolNames) {
        const approvedSet = new Set(params.toolNames);
        setDraftPolicies((prev) => {
          const next = { ...prev };
          for (const tool of updated.tools) {
            if (approvedSet.has(tool.originalName)) {
              next[tool.originalName] = { ...tool.policy };
            }
          }
          return next;
        });
      }
      if (params.toolNames) {
        setExpandedDiffs((prev) => {
          const next = { ...prev };
          for (const name of params.toolNames!) {
            delete next[name];
          }
          return next;
        });
      } else {
        setExpandedDiffs({});
      }
      if (params.approveAll) {
        setReviewFilter("all");
      }
      const msg = params.approveAll
        ? "All pending and drifted tools approved."
        : `Approved ${params.toolNames?.join(", ")}.`;
      setFeedback({ ok: true, message: msg });
      toast.success("Tools approved", msg);
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to approve tools";
      setFeedback({ ok: false, message: msg });
      toast.error("Approval failed", msg);
    } finally {
      setApprovingKey(null);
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
      const cleanPolicies: Record<
        string,
        Pick<UpstreamToolPolicy, "enabled" | "requiredScope" | "readonlyAllowed">
      > = {};
      for (const [name, p] of Object.entries(draftPolicies)) {
        cleanPolicies[name] = {
          enabled: p.enabled,
          requiredScope: p.requiredScope,
          readonlyAllowed: p.readonlyAllowed,
        };
      }
      const updated = await apiRequest<UpstreamProviderDetail>(
        `/providers/${id}/tools`,
        {
          method: "PATCH",
          body: JSON.stringify({ policies: cleanPolicies }),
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

  const toggleDiff = (toolName: string) => {
    setExpandedDiffs((prev) => ({ ...prev, [toolName]: !prev[toolName] }));
  };

  const effectiveReviewFilter: ReviewFilter = useMemo(() => {
    if (!detail) return "all";
    if (reviewFilter === "drifted" && detail.driftedToolCount === 0) {
      return "all";
    }
    if (reviewFilter === "pending" && detail.pendingToolCount === 0) {
      return "all";
    }
    if (
      reviewFilter === "needs_review" &&
      detail.driftedToolCount + detail.pendingToolCount === 0
    ) {
      return "all";
    }
    return reviewFilter;
  }, [detail, reviewFilter]);

  const filteredTools = useMemo(() => {
    if (!detail) return [];
    const q = search.trim().toLowerCase();
    return detail.tools.filter((t) => {
      if (
        effectiveReviewFilter === "drifted" &&
        t.reviewStatus !== UpstreamToolReviewStatus.DRIFTED
      ) {
        return false;
      }
      if (
        effectiveReviewFilter === "pending" &&
        t.reviewStatus !== UpstreamToolReviewStatus.PENDING_APPROVAL
      ) {
        return false;
      }
      if (
        effectiveReviewFilter === "needs_review" &&
        t.reviewStatus === UpstreamToolReviewStatus.APPROVED
      ) {
        return false;
      }
      if (!q) return true;
      return (
        t.originalName.toLowerCase().includes(q) ||
        t.exposedName.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q)
      );
    });
  }, [detail, effectiveReviewFilter, search]);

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
  const needsReviewCount = detail.driftedToolCount + detail.pendingToolCount;

  const renderDriftDiff = (tool: UpstreamProviderToolItem) => {
    if (!tool.drift) return null;
    const { drift } = tool;
    const hasField = (kind: ToolDriftChangeKind) =>
      drift.changedFields.includes(kind);

    return (
      <div className="mt-3 space-y-2.5 rounded-xl border border-warning-border bg-canvas p-3 text-[11px]">
        <div className="flex flex-wrap items-center justify-between gap-2 text-content-muted">
          <span className="font-medium text-warning">
            Changed fields:{" "}
            {drift.changedFields.map(formatDriftFieldLabel).join(", ")}
          </span>
          <span>Detected {formatRelativeTime(drift.detectedAt)}</span>
        </div>

        {hasField(ToolDriftChangeKind.TITLE) && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg border border-danger-border bg-danger-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-danger">
                Previous Title
              </div>
              <div className="mt-0.5 break-words text-content-primary">
                {drift.previousTitle || "(empty)"}
              </div>
            </div>
            <div className="rounded-lg border border-success-border bg-success-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-success">
                Current Title
              </div>
              <div className="mt-0.5 break-words text-content-primary">
                {tool.title || "(empty)"}
              </div>
            </div>
          </div>
        )}

        {hasField(ToolDriftChangeKind.DESCRIPTION) && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg border border-danger-border bg-danger-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-danger">
                Previous Description
              </div>
              <div className="mt-0.5 whitespace-pre-wrap break-words text-content-primary">
                {drift.previousDescription || "(empty)"}
              </div>
            </div>
            <div className="rounded-lg border border-success-border bg-success-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-success">
                Current Description
              </div>
              <div className="mt-0.5 whitespace-pre-wrap break-words text-content-primary">
                {tool.description || "(empty)"}
              </div>
            </div>
          </div>
        )}

        {hasField(ToolDriftChangeKind.ANNOTATIONS) && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg border border-danger-border bg-danger-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-danger">
                Previous Annotations
              </div>
              <pre className="mt-1 max-h-32 overflow-auto font-mono text-[10px] text-content-secondary">
                {formatJsonBlock(drift.previousAnnotations ?? {})}
              </pre>
            </div>
            <div className="rounded-lg border border-success-border bg-success-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-success">
                Current Annotations
              </div>
              <pre className="mt-1 max-h-32 overflow-auto font-mono text-[10px] text-content-secondary">
                {formatJsonBlock(tool.annotations ?? {})}
              </pre>
            </div>
          </div>
        )}

        {hasField(ToolDriftChangeKind.INPUT_SCHEMA) && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg border border-danger-border bg-danger-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-danger">
                Previous Input Schema
              </div>
              <pre className="mt-1 max-h-48 overflow-auto font-mono text-[10px] text-content-secondary">
                {formatJsonBlock(drift.previousInputSchema ?? {})}
              </pre>
            </div>
            <div className="rounded-lg border border-success-border bg-success-subtle/40 p-2">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-success">
                Current Input Schema
              </div>
              <pre className="mt-1 max-h-48 overflow-auto font-mono text-[10px] text-content-secondary">
                {formatJsonBlock(tool.inputSchema)}
              </pre>
            </div>
          </div>
        )}
      </div>
    );
  };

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
                {!detail.autoEnableNewTools && (
                  <Badge variant="outline">Manual approval</Badge>
                )}
                {detail.driftedToolCount > 0 && (
                  <Badge variant="warning">
                    <AlertTriangle className="h-3 w-3" />
                    {detail.driftedToolCount} drifted
                  </Badge>
                )}
                {detail.pendingToolCount > 0 && (
                  <Badge variant="info">
                    <Clock className="h-3 w-3" />
                    {detail.pendingToolCount} pending
                  </Badge>
                )}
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

        {/* Sync Approval Policy Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5 text-xs">
          <label className="flex items-center gap-2.5 text-content-secondary cursor-pointer">
            <input
              type="checkbox"
              name="autoEnableNewTools"
              disabled={!isAdmin || updatingMode}
              checked={detail.autoEnableNewTools}
              onChange={(e) => void handleToggleAutoEnable(e.target.checked)}
              className="rounded border-border-default accent-accent"
            />
            <span>
              <span className="font-medium text-content-primary">
                Auto-enable newly discovered tools
              </span>{" "}
              <span className="text-content-muted">
                (disable to require approval for new tools and pause tools when
                their definition changes)
              </span>
            </span>
          </label>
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

      {/* OAuth 2.1 Connection Card */}
      {detail.oauth && (
        <Card className="space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <KeyRound className="h-4 w-4 text-accent" />
                <h2 className="text-sm font-semibold text-content-primary">
                  Upstream OAuth 2.1 Authentication
                </h2>
                <Badge
                  variant={getOAuthStatusBadge(detail.oauth.status).variant}
                >
                  {getOAuthStatusBadge(detail.oauth.status).label}
                </Badge>
                <Badge variant="outline">
                  {detail.authType === UpstreamAuthType.OAUTH2_AUTH_CODE
                    ? "Authorization Code + PKCE"
                    : "Client Credentials"}
                </Badge>
                {detail.oauth.dynamicClientRegistered && (
                  <Badge variant="info">DCR</Badge>
                )}
              </div>
              <p className="text-xs text-content-muted">
                Access tokens and refresh tokens are encrypted at rest and
                automatically refreshed before expiry.
              </p>
            </div>

            {isAdmin && (
              <div className="flex flex-wrap items-center gap-2">
                {detail.authType === UpstreamAuthType.OAUTH2_AUTH_CODE && (
                  <Button
                    size="sm"
                    isLoading={authorizingOAuth}
                    onClick={() => void handleAuthorizeOAuth()}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>
                      {detail.oauth.status === UpstreamOAuthStatus.CONNECTED
                        ? "Reconnect"
                        : "Authorize"}
                    </span>
                  </Button>
                )}
                {(detail.oauth.hasAccessToken ||
                  detail.oauth.hasRefreshToken) && (
                  <Button
                    variant="secondary"
                    size="sm"
                    isLoading={disconnectingOAuth}
                    onClick={() => void handleDisconnectOAuth()}
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    <span>Disconnect</span>
                  </Button>
                )}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-3">
            <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2">
              <div className="text-[11px] text-content-muted">Client ID</div>
              <div className="mt-0.5 truncate font-mono text-content-primary">
                {detail.oauth.clientId || "Auto-register on authorize (DCR)"}
              </div>
            </div>
            <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2">
              <div className="text-[11px] text-content-muted">Token Status</div>
              <div className="mt-0.5 text-content-primary">
                {detail.oauth.hasAccessToken
                  ? formatTokenExpiry(detail.oauth.tokenExpiresAt)
                  : "No active token"}
              </div>
              {detail.oauth.hasRefreshToken && (
                <div className="text-[10px] text-content-muted">
                  Refresh token stored
                </div>
              )}
            </div>
            <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2">
              <div className="text-[11px] text-content-muted">
                Issuer / Token Endpoint
              </div>
              <div className="mt-0.5 truncate font-mono text-content-primary">
                {detail.oauth.tokenUrl ||
                  detail.oauth.issuerUrl ||
                  "Auto-discovered via RFC 9728/8414"}
              </div>
              {detail.oauth.scopes && (
                <div className="truncate text-[10px] text-content-muted">
                  Scopes: {detail.oauth.scopes}
                </div>
              )}
            </div>
          </div>

          {detail.oauth.lastError && (
            <div className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger">
              <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span className="break-words">{detail.oauth.lastError}</span>
            </div>
          )}
        </Card>
      )}

      {/* Pending / Drifted Tools Review Banner */}
      {needsReviewCount > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-warning-border bg-warning-subtle px-4 py-3 text-xs text-warning">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <div className="font-semibold">
                {detail.driftedToolCount > 0 && detail.pendingToolCount > 0
                  ? `${detail.driftedToolCount} tool(s) changed definition and ${detail.pendingToolCount} new tool(s) await approval`
                  : detail.driftedToolCount > 0
                    ? `${detail.driftedToolCount} tool(s) changed definition since last approval`
                    : `${detail.pendingToolCount} newly discovered tool(s) await approval`}
              </div>
              <p className="mt-0.5 text-[11px] text-content-secondary">
                Inspect changes below and approve trusted tools to mark their
                current definitions as reviewed.
              </p>
            </div>
          </div>

          {isAdmin && (
            <Button
              size="sm"
              variant="secondary"
              isLoading={approvingKey === "__all__"}
              onClick={() => void handleApproveTools({ approveAll: true })}
            >
              <CheckCheck className="h-3.5 w-3.5" />
              <span>Approve All ({needsReviewCount})</span>
            </Button>
          )}
        </div>
      )}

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

          <div className="flex flex-wrap items-center gap-2">
            {needsReviewCount > 0 && (
              <div className="inline-flex items-center rounded-xl border border-border-subtle bg-canvas p-0.5 text-[11px]">
                {(
                  [
                    { id: "all", label: `All (${detail.tools.length})` },
                    {
                      id: "needs_review",
                      label: `Needs review (${needsReviewCount})`,
                    },
                    ...(detail.driftedToolCount > 0
                      ? [
                          {
                            id: "drifted" as const,
                            label: `Drifted (${detail.driftedToolCount})`,
                          },
                        ]
                      : []),
                    ...(detail.pendingToolCount > 0
                      ? [
                          {
                            id: "pending" as const,
                            label: `Pending (${detail.pendingToolCount})`,
                          },
                        ]
                      : []),
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setReviewFilter(tab.id)}
                    className={cn(
                      "rounded-lg px-2.5 py-1 font-medium transition-colors cursor-pointer",
                      effectiveReviewFilter === tab.id
                        ? "bg-surface text-content-primary shadow-xs"
                        : "text-content-muted hover:text-content-secondary",
                    )}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            )}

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
        </div>

        {detail.tools.length === 0 ? (
          <EmptyState
            icon={<Wrench className="h-6 w-6" />}
            title="No tools discovered yet"
            description="Click 'Sync Tools' above to connect to the upstream MCP server and load its tools."
            actionLabel="Sync Tools Now"
            onAction={() => void handleSync()}
          />
        ) : filteredTools.length === 0 ? (
          <div className="rounded-2xl border border-border-subtle bg-canvas/50 px-4 py-8 text-center text-xs text-content-muted">
            No tools match the current filter.
          </div>
        ) : (
          <div className="divide-y divide-border-subtle rounded-2xl border border-border-subtle bg-canvas/50 overflow-hidden">
            {filteredTools.map((tool) => {
              const policy = draftPolicies[tool.originalName] ?? tool.policy;
              const isDrifted =
                tool.reviewStatus === UpstreamToolReviewStatus.DRIFTED;
              const isPending =
                tool.reviewStatus === UpstreamToolReviewStatus.PENDING_APPROVAL;
              const diffOpen = Boolean(expandedDiffs[tool.originalName]);

              return (
                <div
                  key={tool.originalName}
                  className={cn(
                    "px-4 py-3 text-xs transition-colors hover:bg-surface-hover/50",
                    isDrifted && "bg-warning-subtle/25",
                    isPending && "bg-info-subtle/20",
                    !policy.enabled && !isDrifted && !isPending && "opacity-55",
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-4">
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
                          {isDrifted && (
                            <Badge variant="warning">
                              <AlertTriangle className="h-3 w-3" />
                              Drifted
                              {tool.drift?.changedFields.length
                                ? `: ${tool.drift.changedFields
                                    .map(formatDriftFieldLabel)
                                    .join(", ")}`
                                : ""}
                            </Badge>
                          )}
                          {isPending && (
                            <Badge variant="info">
                              <Clock className="h-3 w-3" />
                              Pending approval
                            </Badge>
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

                    <div className="flex shrink-0 flex-wrap items-center gap-2.5">
                      {isDrifted && tool.drift && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => toggleDiff(tool.originalName)}
                        >
                          {diffOpen ? (
                            <ChevronUp className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5" />
                          )}
                          <span>{diffOpen ? "Hide diff" : "Inspect"}</span>
                        </Button>
                      )}

                      {canTest && (
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={!tool.policy.enabled}
                          title={
                            tool.policy.enabled
                              ? `Test ${tool.exposedName}`
                              : "Enable tool to test"
                          }
                          onClick={() =>
                            setTestingTool({
                              moduleId: detail.slug,
                              moduleName: detail.name,
                              toolName: tool.exposedName,
                              title: tool.title,
                              description: tool.description,
                              requiredScope: tool.policy.requiredScope,
                              readonlyAvailable: tool.policy.readonlyAllowed,
                              risk: tool.destructiveHint
                                ? "high"
                                : tool.readOnlyHint
                                  ? "low"
                                  : "medium",
                              parameters: tool.parameters,
                              exampleArgs: {},
                            })
                          }
                        >
                          <Play className="h-3.5 w-3.5" />
                          <span>Test</span>
                        </Button>
                      )}

                      {isAdmin && (isDrifted || isPending) && (
                        <Button
                          size="sm"
                          variant="secondary"
                          isLoading={approvingKey === tool.originalName}
                          onClick={() =>
                            void handleApproveTools({
                              toolNames: [tool.originalName],
                            })
                          }
                        >
                          <Check className="h-3.5 w-3.5" />
                          <span>Approve</span>
                        </Button>
                      )}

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

                  {isDrifted && diffOpen && renderDriftDiff(tool)}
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

      <ToolPlaygroundModal
        tool={testingTool}
        onClose={() => setTestingTool(null)}
      />
    </div>
  );
}
