import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowUpRight,
  Blocks,
  Check,
  Copy,
  Globe,
  Info,
  KeyRound,
  LayoutDashboard,
  RefreshCw,
  Route,
  ServerOff,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";
import {
  AuditCategory,
  AuditStatus,
  DashboardAnalyticsRange,
  DashboardAttentionKind,
  DashboardAttentionSeverity,
  SseEventType,
  UserRole,
  type AuditLogEntry,
  type DashboardAnalyticsResponse,
  type DashboardAttentionItem,
  type DashboardRuntimeResponse,
  type DashboardSummary,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useAuth } from "../../context/AuthContext";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";
import { LiveRuntimeCard } from "./LiveRuntimeCard";
import { TrafficAnalyticsCard } from "./TrafficAnalyticsCard";

type SummaryTab = "audit" | "tools";

const ATTENTION_PREVIEW_LIMIT = 6;

function getAttentionActionLabel(kind: DashboardAttentionKind): string {
  switch (kind) {
    case DashboardAttentionKind.PROVIDER_OAUTH_EXPIRED:
    case DashboardAttentionKind.PROVIDER_OAUTH_ERROR:
      return "Reconnect";
    case DashboardAttentionKind.PROVIDER_OAUTH_PENDING:
      return "Authorize";
    case DashboardAttentionKind.PROVIDER_TOOL_DRIFT:
    case DashboardAttentionKind.PROVIDER_TOOLS_PENDING:
      return "Review";
    case DashboardAttentionKind.API_KEY_EXPIRING:
      return "Manage keys";
    case DashboardAttentionKind.SERVER_OFFLINE:
      return "Check host";
    default:
      return "Inspect";
  }
}

function getAttentionIcon(item: DashboardAttentionItem) {
  switch (item.kind) {
    case DashboardAttentionKind.PROVIDER_OAUTH_EXPIRED:
    case DashboardAttentionKind.PROVIDER_OAUTH_ERROR:
    case DashboardAttentionKind.PROVIDER_OAUTH_PENDING:
      return ShieldAlert;
    case DashboardAttentionKind.SERVER_OFFLINE:
      return ServerOff;
    case DashboardAttentionKind.API_KEY_EXPIRING:
      return KeyRound;
    case DashboardAttentionKind.PROVIDER_TOOL_DRIFT:
    case DashboardAttentionKind.PROVIDER_TOOLS_PENDING:
      return Wrench;
    default:
      return item.severity === DashboardAttentionSeverity.DANGER
        ? AlertOctagon
        : item.severity === DashboardAttentionSeverity.WARNING
          ? AlertTriangle
          : Info;
  }
}

function DonutGauge({
  percentage,
  label,
  sublabel,
  tone = "accent",
}: {
  percentage: number;
  label: string;
  sublabel: string;
  tone?: "accent" | "success";
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(percentage)));
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative mx-auto flex h-44 w-44 items-center justify-center">
      <svg className="h-full w-full -rotate-90" viewBox="0 0 140 140">
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          strokeWidth="12"
          className="stroke-muted"
        />
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          className={cn(
            "transition-all duration-500",
            tone === "success" ? "stroke-success" : "stroke-accent",
          )}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-[11px] font-medium text-content-muted">
          {label}
        </span>
        <span className="mt-0.5 text-2xl font-bold tabular-nums tracking-tight text-content-primary">
          {clamped}%
        </span>
        <span className="mt-0.5 text-[11px] text-content-muted">
          {sublabel}
        </span>
      </div>
    </div>
  );
}

export function DashboardView() {
  const { user, config } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [analytics, setAnalytics] =
    useState<DashboardAnalyticsResponse | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(true);
  const [analyticsRange, setAnalyticsRange] = useState<DashboardAnalyticsRange>(
    DashboardAnalyticsRange.LAST_24H,
  );
  const [runtime, setRuntime] = useState<DashboardRuntimeResponse | null>(null);
  const [runtimeLoading, setRuntimeLoading] = useState(true);
  const analyticsDebounceRef = useRef<number | null>(null);
  const analyticsReqIdRef = useRef(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [summaryTab, setSummaryTab] = useState<SummaryTab>("audit");
  const [showAllAttention, setShowAllAttention] = useState(false);

  const loadRuntime = useCallback(async (silent = false) => {
    if (!silent) setRuntimeLoading(true);
    try {
      const data = await apiRequest<DashboardRuntimeResponse>(
        "/dashboard/runtime",
      );
      setRuntime(data);
    } catch {
      // Summary toast handles explicit refresh failures
    } finally {
      if (!silent) setRuntimeLoading(false);
    }
  }, []);

  const loadAnalytics = useCallback(
    async (range: DashboardAnalyticsRange, silent = false) => {
      const reqId = ++analyticsReqIdRef.current;
      if (!silent) setAnalyticsLoading(true);
      try {
        const data = await apiRequest<DashboardAnalyticsResponse>(
          `/dashboard/analytics?range=${encodeURIComponent(range)}`,
        );
        if (reqId === analyticsReqIdRef.current) {
          setAnalytics(data);
        }
      } catch {
        // Summary toast handles explicit refresh failures
      } finally {
        if (!silent && reqId === analyticsReqIdRef.current) {
          setAnalyticsLoading(false);
        }
      }
    },
    [],
  );

  const loadSummary = useCallback(
    async (withSpinner = false) => {
      if (withSpinner) setRefreshing(true);
      try {
        const data = await apiRequest<DashboardSummary>("/dashboard/summary");
        setSummary(data);
      } catch {
        if (withSpinner) {
          toast.error("Failed to refresh dashboard");
        }
      } finally {
        setLoading(false);
        if (withSpinner) setRefreshing(false);
      }
    },
    [toast],
  );

  useEffect(() => {
    void loadSummary();
    void loadRuntime();
  }, [loadSummary, loadRuntime]);

  useEffect(() => {
    void loadAnalytics(analyticsRange);
  }, [analyticsRange, loadAnalytics]);

  useEffect(() => {
    return () => {
      if (analyticsDebounceRef.current !== null) {
        window.clearTimeout(analyticsDebounceRef.current);
      }
    };
  }, []);

  const scheduleAnalyticsRefresh = useCallback(() => {
    if (analyticsDebounceRef.current !== null) {
      window.clearTimeout(analyticsDebounceRef.current);
    }
    analyticsDebounceRef.current = window.setTimeout(() => {
      analyticsDebounceRef.current = null;
      void loadAnalytics(analyticsRange, true);
      void loadRuntime(true);
    }, 1500);
  }, [analyticsRange, loadAnalytics, loadRuntime]);

  useSSE({
    [SseEventType.AUDIT_LOG_CREATED]: (payload) => {
      const entry = payload as AuditLogEntry;
      setSummary((prev) =>
        prev
          ? {
              ...prev,
              audit: {
                ...prev.audit,
                total: prev.audit.total + 1,
                last24h: prev.audit.last24h + 1,
                success:
                  prev.audit.success +
                  (entry.status === AuditStatus.SUCCESS ? 1 : 0),
                error:
                  prev.audit.error +
                  (entry.status === AuditStatus.ERROR ? 1 : 0),
                denied:
                  prev.audit.denied +
                  (entry.status === AuditStatus.DENIED ? 1 : 0),
              },
              recentLogs: [entry, ...prev.recentLogs].slice(0, 15),
            }
          : prev,
      );
      if (entry.category === AuditCategory.TOOL_CALL) {
        scheduleAnalyticsRefresh();
      }
    },
    [SseEventType.SERVER_STATUS_UPDATED]: () => void loadSummary(),
    [SseEventType.TOKEN_REVOKED]: () => void loadSummary(),
    [SseEventType.API_KEY_UPDATED]: () => void loadSummary(),
    [SseEventType.PROVIDER_UPDATED]: () => {
      void loadSummary();
      void loadRuntime(true);
    },
    [SseEventType.JOB_UPDATED]: () => void loadRuntime(true),
  });

  const copyText = (key: string, value: string, label: string) => {
    void navigator.clipboard.writeText(value);
    setCopiedKey(key);
    toast.success("Copied to clipboard", `${label} endpoint URL copied.`);
    window.setTimeout(() => setCopiedKey(null), 1500);
  };

  const mcpUrl = config?.mcpEndpoint || `${window.location.origin}/mcp`;
  const mcpRoUrl =
    config?.mcpReadonlyEndpoint || `${window.location.origin}/mcp-readonly`;

  const displayOrigin = useMemo(() => {
    try {
      return new URL(mcpUrl).host;
    } catch {
      return mcpUrl;
    }
  }, [mcpUrl]);

  const toolStats = useMemo(() => {
    const tools = summary?.tools ?? [];
    const total = tools.length;
    const readonly = tools.filter((t) => t.readonlyAvailable).length;
    const mutating = total - readonly;
    const highRisk = tools.filter((t) => t.risk === "high").length;
    const readonlyPct = total > 0 ? Math.round((readonly / total) * 100) : 0;
    return { total, readonly, mutating, highRisk, readonlyPct };
  }, [summary?.tools]);

  const auditSuccessRate = useMemo(() => {
    if (!summary || summary.audit.total === 0) return 100;
    return Math.round((summary.audit.success / summary.audit.total) * 100);
  }, [summary]);

  const attentionSummary = useMemo(() => {
    const items = summary?.attention ?? [];
    let danger = 0;
    let warning = 0;
    let info = 0;
    for (const item of items) {
      if (item.severity === DashboardAttentionSeverity.DANGER) danger += 1;
      else if (item.severity === DashboardAttentionSeverity.WARNING) warning += 1;
      else info += 1;
    }
    const visible = showAllAttention
      ? items
      : items.slice(0, ATTENTION_PREVIEW_LIMIT);
    return { items, visible, danger, warning, info };
  }, [summary?.attention, showAllAttention]);

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-bold tracking-tight text-content-primary flex items-center gap-2.5">
            <LayoutDashboard className="h-6 w-6 text-accent" />
            <span>Dashboard</span>
          </h1>
          <p className="text-sm text-content-muted mt-0.5">
            Welcome back{user?.name ? `, ${user.name}` : ""}. Overview of your
            MCP providers, credentials, and recent activity.
          </p>
        </div>

        <Button
          variant="secondary"
          size="sm"
          disabled={refreshing}
          onClick={() => {
            void loadSummary(true);
            void loadAnalytics(analyticsRange, true);
            void loadRuntime(true);
          }}
          className="shrink-0 self-start sm:self-auto"
        >
          <RefreshCw
            className={cn("h-3.5 w-3.5", refreshing && "animate-spin")}
          />
          <span>Refresh</span>
        </Button>
      </div>

      {/* 4-Column Summary Cards */}
      {loading && !summary ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          <Skeleton className="h-28 rounded-2xl" />
          <Skeleton className="h-28 rounded-2xl" />
          <Skeleton className="h-28 rounded-2xl" />
          <Skeleton className="h-28 rounded-2xl" />
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          <Card
            variant="interactive"
            className="p-4"
            onClick={() => navigate("/tools")}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                MCP Tools
              </span>
              <div className="h-8 w-8 rounded-xl bg-accent-subtle text-accent flex items-center justify-center">
                <Wrench className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-content-primary">
                {toolStats.total}
              </span>
              <span className="text-xs text-content-muted">exposed</span>
            </div>
            <p className="mt-1 text-xs text-content-muted">
              {toolStats.readonly} read-only · {toolStats.mutating} write/exec
            </p>
          </Card>

          <Card
            variant="interactive"
            className="p-4"
            onClick={() => navigate("/providers")}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                Providers
              </span>
              <div className="h-8 w-8 rounded-xl bg-success-subtle text-success flex items-center justify-center">
                <Blocks className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-content-primary">
                {summary?.modules.length ?? 0}
              </span>
              <span className="text-xs text-content-muted">active</span>
            </div>
            <p className="mt-1 text-xs text-content-muted">
              {summary?.servers.online ?? 0}/{summary?.servers.total ?? 0} hosts
              online
            </p>
          </Card>

          <Card
            variant="interactive"
            className="p-4"
            onClick={() => navigate("/access")}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                Credentials
              </span>
              <div className="h-8 w-8 rounded-xl bg-info-subtle text-info flex items-center justify-center">
                <KeyRound className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-content-primary">
                {(summary?.apiKeys.active ?? 0) +
                  (summary?.oauth.activeTokens ?? 0)}
              </span>
              <span className="text-xs text-content-muted">active</span>
            </div>
            <p className="mt-1 text-xs text-content-muted">
              {summary?.apiKeys.active ?? 0} API keys ·{" "}
              {summary?.oauth.activeTokens ?? 0} OAuth tokens
            </p>
          </Card>

          <Card
            variant="interactive"
            className="p-4"
            onClick={() => navigate("/audit")}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                Calls (24h)
              </span>
              <div className="h-8 w-8 rounded-xl bg-elevated border border-border-subtle text-content-secondary flex items-center justify-center">
                <Activity className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-content-primary">
                {summary?.audit.last24h ?? 0}
              </span>
              <span className="text-xs text-content-muted">
                ({auditSuccessRate}% ok)
              </span>
            </div>
            <p className="mt-1 text-xs text-content-muted">
              {summary?.audit.total ?? 0} total · {summary?.audit.denied ?? 0}{" "}
              denied
            </p>
          </Card>
        </div>
      )}

      {/* Needs Attention Actionable Alerts Card */}
      {attentionSummary.items.length > 0 && (
        <Card
          className={cn(
            "p-4 space-y-3 border",
            attentionSummary.danger > 0
              ? "border-danger-border"
              : attentionSummary.warning > 0
                ? "border-warning-border"
                : "border-info-border",
          )}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <div
                className={cn(
                  "h-8 w-8 rounded-xl flex items-center justify-center shrink-0",
                  attentionSummary.danger > 0
                    ? "bg-danger-subtle text-danger"
                    : attentionSummary.warning > 0
                      ? "bg-warning-subtle text-warning"
                      : "bg-info-subtle text-info",
                )}
              >
                <AlertTriangle className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-sm font-semibold text-content-primary">
                    Needs Attention
                  </h2>
                  {attentionSummary.danger > 0 && (
                    <Badge variant="danger">
                      {attentionSummary.danger} critical
                    </Badge>
                  )}
                  {attentionSummary.warning > 0 && (
                    <Badge variant="warning">
                      {attentionSummary.warning} warning
                    </Badge>
                  )}
                  {attentionSummary.info > 0 && (
                    <Badge variant="info">{attentionSummary.info} review</Badge>
                  )}
                </div>
                <p className="text-xs text-content-muted">
                  Active issues across providers, hosts, and expiring
                  credentials.
                </p>
              </div>
            </div>

            {attentionSummary.items.length > ATTENTION_PREVIEW_LIMIT && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setShowAllAttention((prev) => !prev)}
              >
                {showAllAttention
                  ? "Show less"
                  : `Show all (${attentionSummary.items.length})`}
              </Button>
            )}
          </div>

          <div className="divide-y divide-border-subtle overflow-hidden rounded-2xl border border-border-subtle bg-canvas/60">
            {attentionSummary.visible.map((item) => {
              const Icon = getAttentionIcon(item);
              const badgeVariant =
                item.severity === DashboardAttentionSeverity.DANGER
                  ? "danger"
                  : item.severity === DashboardAttentionSeverity.WARNING
                    ? "warning"
                    : "info";
              const iconClass =
                item.severity === DashboardAttentionSeverity.DANGER
                  ? "bg-danger-subtle text-danger border border-danger-border"
                  : item.severity === DashboardAttentionSeverity.WARNING
                    ? "bg-warning-subtle text-warning border border-warning-border"
                    : "bg-info-subtle text-info border border-info-border";

              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigate(item.targetPath)}
                  className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-surface-hover/60 cursor-pointer"
                >
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <div
                      className={cn(
                        "mt-0.5 h-7 w-7 rounded-lg flex items-center justify-center shrink-0",
                        iconClass,
                      )}
                    >
                      <Icon className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs font-semibold text-content-primary truncate">
                          {item.title}
                        </span>
                        <Badge variant={badgeVariant}>{item.severity}</Badge>
                      </div>
                      <p className="mt-0.5 text-[11px] text-content-muted line-clamp-1">
                        {item.detail}
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex items-center gap-1 shrink-0 text-xs font-semibold text-accent">
                    <span>{getAttentionActionLabel(item.kind)}</span>
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </span>
                </button>
              );
            })}
          </div>
        </Card>
      )}

      {/* Quick-Connect MCP Endpoints Bar */}
      <Card className="p-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="h-9 w-9 rounded-xl bg-accent-subtle text-accent flex items-center justify-center shrink-0">
              <Globe className="h-4.5 w-4.5" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-sm font-semibold text-content-primary">
                  Streamable HTTP Endpoints
                </span>
                <Badge variant="default">{displayOrigin}</Badge>
              </div>
              <p className="text-xs text-content-muted truncate">
                Supports OAuth and API keys.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => copyText("rw", mcpUrl, "/mcp")}
              title={mcpUrl}
            >
              {copiedKey === "rw" ? (
                <Check className="h-3.5 w-3.5 text-success" />
              ) : (
                <Copy className="h-3.5 w-3.5 text-content-muted" />
              )}
              <span className="font-mono">/mcp</span>
            </Button>

            <Button
              variant="secondary"
              size="sm"
              onClick={() => copyText("ro", mcpRoUrl, "/mcp-readonly")}
              title={mcpRoUrl}
            >
              {copiedKey === "ro" ? (
                <Check className="h-3.5 w-3.5 text-success" />
              ) : (
                <Copy className="h-3.5 w-3.5 text-content-muted" />
              )}
              <span className="font-mono">/mcp-readonly</span>
            </Button>

            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate("/endpoints")}
            >
              <Route className="h-3.5 w-3.5" />
              <span>Manage Endpoints</span>
            </Button>
          </div>
        </div>
      </Card>

      {/* Activity & Latency Analytics Card */}
      <TrafficAnalyticsCard
        analytics={analytics}
        loading={analyticsLoading}
        range={analyticsRange}
        onRangeChange={setAnalyticsRange}
      />

      {/* Live Runtime Monitor Card */}
      <LiveRuntimeCard
        runtime={runtime}
        loading={runtimeLoading}
        canControl={
          user?.role === UserRole.ADMIN || user?.role === UserRole.OPERATOR
        }
        onRefresh={() => void loadRuntime(true)}
      />

      {/* Main 2-Column Workspace Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left: Recent Activity */}
        <Card className="flex flex-col gap-4 lg:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Terminal className="h-4 w-4 text-accent" />
              <div>
                <h2 className="text-sm font-semibold text-content-primary">
                  Recent Activity
                </h2>
                <p className="text-xs text-content-muted">
                  Latest MCP tool calls and events across your endpoints
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => navigate("/audit")}
              className="inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline cursor-pointer"
            >
              View all
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {loading && !summary ? (
            <div className="space-y-2.5">
              <Skeleton className="h-12 w-full rounded-xl" />
              <Skeleton className="h-12 w-full rounded-xl" />
              <Skeleton className="h-12 w-full rounded-xl" />
            </div>
          ) : !summary || summary.recentLogs.length === 0 ? (
            <div className="flex flex-1 items-center justify-center rounded-2xl border border-dashed border-border-default bg-canvas/50 px-6 py-12 text-center text-xs text-content-muted">
              No MCP tool executions yet. Copy an endpoint above to connect your
              MCP client.
            </div>
          ) : (
            <div className="divide-y divide-border-subtle overflow-hidden rounded-2xl border border-border-subtle bg-canvas/60">
              {summary.recentLogs.slice(0, 10).map((log) => (
                <div
                  key={log.id}
                  className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs transition-colors hover:bg-surface-hover/60"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={cn(
                          "h-2 w-2 shrink-0 rounded-full",
                          log.status === AuditStatus.SUCCESS
                            ? "bg-success"
                            : log.status === AuditStatus.DENIED
                              ? "bg-warning"
                              : "bg-danger",
                        )}
                      />
                      <code className="font-mono font-semibold text-content-primary">
                        {log.toolName}
                      </code>
                      {log.serverName && (
                        <Badge variant="default">{log.serverName}</Badge>
                      )}
                      <Badge
                        variant={
                          log.status === AuditStatus.SUCCESS
                            ? "success"
                            : log.status === AuditStatus.DENIED
                              ? "warning"
                              : "danger"
                        }
                      >
                        {log.status}
                      </Badge>
                    </div>
                    <div className="mt-0.5 truncate pl-3.5 text-[11px] text-content-muted">
                      {log.userName || "Unknown"} via{" "}
                      {log.clientName || "MCP Client"} · {log.durationMs}ms
                    </div>
                  </div>
                  <span className="shrink-0 tabular-nums text-[11px] text-content-muted">
                    {formatRelativeTime(log.createdAt)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Right: Activity & Tool Summary */}
        <Card className="flex flex-col justify-between gap-4 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-content-primary">
              Activity &amp; Tools
            </h2>
            <span className="flex items-center gap-1 text-[11px] text-content-muted">
              <ShieldCheck className="h-3.5 w-3.5 text-success" />
              Policies active
            </span>
          </div>

          <div className="grid grid-cols-2 rounded-xl border border-border-default bg-canvas p-1">
            <button
              type="button"
              onClick={() => setSummaryTab("audit")}
              className={cn(
                "rounded-lg py-1.5 text-xs font-semibold transition-all cursor-pointer",
                summaryTab === "audit"
                  ? "bg-surface-hover text-content-primary border border-border-default"
                  : "text-content-muted hover:text-content-primary border border-transparent",
              )}
            >
              Audit Summary
            </button>
            <button
              type="button"
              onClick={() => setSummaryTab("tools")}
              className={cn(
                "rounded-lg py-1.5 text-xs font-semibold transition-all cursor-pointer",
                summaryTab === "tools"
                  ? "bg-surface-hover text-content-primary border border-border-default"
                  : "text-content-muted hover:text-content-primary border border-transparent",
              )}
            >
              Tool Mix
            </button>
          </div>

          {summaryTab === "audit" ? (
            <>
              <DonutGauge
                percentage={auditSuccessRate}
                label="Success rate"
                sublabel={`${summary?.audit.success ?? 0} / ${summary?.audit.total ?? 0} calls`}
                tone="accent"
              />
              <div className="grid grid-cols-2 gap-2.5">
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">
                    Calls (24h)
                  </div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-content-primary">
                    {summary?.audit.last24h ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">
                    Total Recorded
                  </div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-content-primary">
                    {summary?.audit.total ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">Denied</div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-warning">
                    {summary?.audit.denied ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">Errors</div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-danger">
                    {summary?.audit.error ?? 0}
                  </div>
                </div>
              </div>
            </>
          ) : (
            <>
              <DonutGauge
                percentage={toolStats.readonlyPct}
                label="Read-only"
                sublabel={`${toolStats.readonly} / ${toolStats.total} tools`}
                tone="success"
              />
              <div className="grid grid-cols-2 gap-2.5">
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">
                    Total MCP Tools
                  </div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-content-primary">
                    {toolStats.total}
                  </div>
                </div>
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">
                    Read-Only Safe
                  </div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-success">
                    {toolStats.readonly}
                  </div>
                </div>
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">
                    Write &amp; Exec
                  </div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-accent">
                    {toolStats.mutating}
                  </div>
                </div>
                <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
                  <div className="text-[11px] text-content-muted">
                    High Risk
                  </div>
                  <div className="mt-0.5 text-base font-bold tabular-nums text-danger">
                    {toolStats.highRisk}
                  </div>
                </div>
              </div>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
