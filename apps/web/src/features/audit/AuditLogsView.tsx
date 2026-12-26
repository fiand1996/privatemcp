import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Download,
  Globe,
  KeyRound,
  Settings2,
  Terminal,
} from "lucide-react";
import {
  AuditCategory,
  AuditStatus,
  SseEventType,
  type AuditLogEntry,
  type AuditLogListResponse,
  type DashboardSummary,
  type EndpointsListResponse,
  type McpEndpointRecord,
  type McpModuleDescriptor,
  type ProviderEndpointSummary,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { Pagination } from "../../common/components/ui/Pagination";
import { SearchInput } from "../../common/components/ui/SearchInput";
import { PageHeader } from "../../common/components/ui/Section";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";

type TimeRange = "1h" | "24h" | "7d" | "30d" | "all";

const TIME_RANGE_MS: Record<Exclude<TimeRange, "all">, number> = {
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
  "30d": 30 * 24 * 60 * 60 * 1000,
};

function formatEndpointBadge(slug: string | null): string | null {
  if (!slug) return null;
  if (slug === "mcp") return "/mcp";
  if (slug === "mcp-readonly") return "/mcp-readonly";
  return `/mcp/${slug}`;
}

function getCategoryMeta(category: AuditCategory): {
  label: string;
  variant: "default" | "accent" | "info" | "warning";
  icon: typeof Terminal;
} {
  switch (category) {
    case AuditCategory.AUTH_ACCESS:
      return { label: "Auth", variant: "warning", icon: KeyRound };
    case AuditCategory.ADMIN_MUTATION:
      return { label: "Admin", variant: "accent", icon: Settings2 };
    default:
      return { label: "Tool", variant: "info", icon: Terminal };
  }
}

export function AuditLogsView() {
  const toast = useToast();
  const [items, setItems] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(50);

  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [endpointFilter, setEndpointFilter] = useState<string>("all");
  const [providerFilter, setProviderFilter] = useState<string>("all");
  const [timeRange, setTimeRange] = useState<TimeRange>("all");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");

  const [customEndpoints, setCustomEndpoints] = useState<McpEndpointRecord[]>(
    [],
  );
  const [providerEndpoints, setProviderEndpoints] = useState<
    ProviderEndpointSummary[]
  >([]);
  const [providers, setProviders] = useState<McpModuleDescriptor[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState<"json" | "csv" | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    Promise.all([
      apiRequest<EndpointsListResponse>("/endpoints").catch(() => ({
        builtins: [],
        providerEndpoints: [],
        items: [],
      })),
      apiRequest<DashboardSummary>("/dashboard/summary").catch(() => null),
    ]).then(([epRes, sumRes]) => {
      setCustomEndpoints(epRes.items);
      setProviderEndpoints(epRes.providerEndpoints ?? []);
      if (sumRes) setProviders(sumRes.modules);
    });
  }, []);

  const buildFilterParams = useCallback(
    (includePaging = true) => {
      const params = new URLSearchParams();
      if (includePaging) {
        params.set("limit", String(limit));
        params.set("offset", String((page - 1) * limit));
      }
      if (categoryFilter !== "all") params.set("category", categoryFilter);
      if (statusFilter !== "all") params.set("status", statusFilter);
      if (endpointFilter !== "all") params.set("endpointSlug", endpointFilter);
      if (providerFilter !== "all") params.set("providerId", providerFilter);
      if (debouncedSearch) params.set("search", debouncedSearch);
      if (timeRange !== "all") {
        params.set("from", String(Date.now() - TIME_RANGE_MS[timeRange]));
      }
      return params;
    },
    [
      page,
      limit,
      categoryFilter,
      statusFilter,
      endpointFilter,
      providerFilter,
      debouncedSearch,
      timeRange,
    ],
  );

  const loadLogs = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const params = buildFilterParams(true);
        const res = await apiRequest<AuditLogListResponse>(
          `/audit?${params.toString()}`,
        );
        setItems(res.items);
        setTotal(res.total);
      } finally {
        setLoading(false);
      }
    },
    [buildFilterParams],
  );

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useSSE({
    [SseEventType.AUDIT_LOG_CREATED]: (payload) => {
      if (page !== 1 || debouncedSearch) return;
      const entry = payload as AuditLogEntry;
      const catOk =
        categoryFilter === "all" || entry.category === categoryFilter;
      const statusOk =
        statusFilter === "all" || entry.status === statusFilter;
      const endpointOk =
        endpointFilter === "all" || entry.endpointSlug === endpointFilter;
      const providerOk =
        providerFilter === "all" || entry.providerId === providerFilter;
      if (catOk && statusOk && endpointOk && providerOk) {
        setItems((prev) => [entry, ...prev].slice(0, limit));
        setTotal((prev) => prev + 1);
      }
    },
  });

  const handleExport = async (format: "json" | "csv") => {
    setExporting(format);
    try {
      const params = buildFilterParams(false);
      params.set("format", format);
      const res = await fetch(`/api/v1/audit/export?${params.toString()}`, {
        credentials: "include",
      });
      if (!res.ok) {
        toast.error("Export failed", `Server returned ${res.status}`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `privatemcp-audit.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(
        "Audit log exported",
        `Downloaded privatemcp-audit.${format}.`,
      );
    } finally {
      setExporting(null);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / limit));

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      <PageHeader
        title={
          <>
            <Terminal className="h-6 w-6 text-accent" />
            <span>Audit Logs</span>
          </>
        }
        description="Live log of MCP tool calls, OAuth and API key auth events, and admin changes with automatic secret redaction."
        action={
          <>
            <Button
              variant="secondary"
              size="sm"
              isLoading={exporting === "json"}
              disabled={exporting !== null}
              onClick={() => void handleExport("json")}
            >
              {exporting !== "json" && <Download className="h-3.5 w-3.5" />}
              <span>JSON</span>
            </Button>
            <Button
              variant="secondary"
              size="sm"
              isLoading={exporting === "csv"}
              disabled={exporting !== null}
              onClick={() => void handleExport("csv")}
            >
              {exporting !== "csv" && <Download className="h-3.5 w-3.5" />}
              <span>CSV</span>
            </Button>
          </>
        }
      />

      {/* Row 1: Category Tabs + Search */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-xl border border-border-default bg-surface p-1">
          {(
            [
              { id: "all", label: "All Events" },
              { id: AuditCategory.TOOL_CALL, label: "Tool Calls" },
              { id: AuditCategory.AUTH_ACCESS, label: "Auth & Access" },
              { id: AuditCategory.ADMIN_MUTATION, label: "Admin Changes" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setCategoryFilter(tab.id);
                setPage(1);
              }}
              className={cn(
                "rounded-lg px-3 py-1.5 text-xs font-medium transition-all cursor-pointer border",
                categoryFilter === tab.id
                  ? "bg-surface-hover text-content-primary border-border-default font-semibold"
                  : "text-content-secondary hover:text-content-primary border-transparent",
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <SearchInput
          value={searchInput}
          onChange={setSearchInput}
          placeholder="Search action, IP, UA, user..."
          wrapperClassName="w-full sm:w-72"
        />
      </div>

      {/* Row 2: Filters + Status Pills */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="default">{total} matching</Badge>

          <select
            aria-label="Filter by time range"
            value={timeRange}
            onChange={(e) => {
              setTimeRange(e.target.value as TimeRange);
              setPage(1);
            }}
            className="h-8 rounded-full border border-border-default bg-surface px-3 text-xs text-content-primary outline-none transition-colors focus:border-accent"
          >
            <option value="all">All Time</option>
            <option value="1h">Last 1 hour</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
          </select>

          <select
            aria-label="Filter by endpoint"
            value={endpointFilter}
            onChange={(e) => {
              setEndpointFilter(e.target.value);
              setPage(1);
            }}
            className="h-8 rounded-full border border-border-default bg-surface px-3 text-xs text-content-primary outline-none transition-colors focus:border-accent"
          >
            <option value="all">All Endpoints</option>
            <option value="mcp">/mcp</option>
            <option value="mcp-readonly">/mcp-readonly</option>
            {customEndpoints.map((ep) => (
              <option key={ep.id} value={ep.slug}>
                /mcp/{ep.slug}
              </option>
            ))}
            {providerEndpoints.map((pe) => (
              <option key={`auto-${pe.slug}`} value={pe.slug}>
                /mcp/{pe.slug} (Auto)
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by provider"
            value={providerFilter}
            onChange={(e) => {
              setProviderFilter(e.target.value);
              setPage(1);
            }}
            className="h-8 rounded-full border border-border-default bg-surface px-3 text-xs text-content-primary outline-none transition-colors focus:border-accent"
          >
            <option value="all">All Providers</option>
            {providers.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.id})
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-border-default bg-surface p-1">
          {(
            [
              "all",
              AuditStatus.SUCCESS,
              AuditStatus.DENIED,
              AuditStatus.ERROR,
            ] as const
          ).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => {
                setStatusFilter(st);
                setPage(1);
              }}
              className={cn(
                "rounded-lg px-2.5 py-1 text-xs font-medium transition-all cursor-pointer border",
                statusFilter === st
                  ? "bg-surface-hover text-content-primary border-border-default font-semibold"
                  : "text-content-secondary hover:text-content-primary border-transparent",
              )}
            >
              {st === "all" ? "All" : st.charAt(0).toUpperCase() + st.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {/* Audit List Card */}
      <Card className="overflow-hidden p-0">
        {loading && items.length === 0 ? (
          <div className="p-5 space-y-2.5">
            <Skeleton className="h-12 w-full rounded-xl" />
            <Skeleton className="h-12 w-full rounded-xl" />
            <Skeleton className="h-12 w-full rounded-xl" />
            <Skeleton className="h-12 w-full rounded-xl" />
          </div>
        ) : items.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Activity className="h-6 w-6" />}
              title="No audit events found"
              description="Tool calls, authentication events, and admin changes will appear here in real time."
            />
          </div>
        ) : (
          <div className="divide-y divide-border-subtle">
            {items.map((entry) => {
              const isExpanded = expandedId === entry.id;
              const epBadge = formatEndpointBadge(entry.endpointSlug);
              const cat = getCategoryMeta(entry.category);
              const CatIcon = cat.icon;

              return (
                <div key={entry.id} className="text-xs">
                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                    className="flex w-full items-center justify-between gap-4 px-4 py-3.5 text-left transition-colors hover:bg-surface-hover cursor-pointer"
                  >
                    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                      {isExpanded ? (
                        <ChevronDown className="h-4 w-4 shrink-0 text-content-muted" />
                      ) : (
                        <ChevronRight className="h-4 w-4 shrink-0 text-content-muted" />
                      )}
                      <Badge variant={cat.variant}>
                        <CatIcon className="h-3 w-3" />
                        {cat.label}
                      </Badge>
                      <code className="font-mono font-semibold text-content-primary">
                        {entry.toolName}
                      </code>
                      {epBadge && <Badge variant="info">{epBadge}</Badge>}
                      {entry.providerId && (
                        <Badge variant="accent">{entry.providerId}</Badge>
                      )}
                      {entry.serverName &&
                        entry.serverName !== entry.providerId && (
                          <Badge variant="default">{entry.serverName}</Badge>
                        )}
                      <Badge
                        variant={
                          entry.status === AuditStatus.SUCCESS
                            ? "success"
                            : entry.status === AuditStatus.DENIED
                              ? "warning"
                              : "danger"
                        }
                      >
                        {entry.status}
                      </Badge>
                      <span className="truncate text-[11px] text-content-muted">
                        {entry.userName || "Anonymous"} via{" "}
                        {entry.clientName || entry.authType}
                      </span>
                    </div>

                    <div className="flex shrink-0 items-center gap-2.5 text-[11px] text-content-muted">
                      {entry.ipAddress && (
                        <span className="hidden items-center gap-1 rounded-md bg-muted px-1.5 py-0.5 font-mono text-[10px] text-content-secondary md:inline-flex">
                          <Globe className="h-3 w-3 text-content-muted" />
                          {entry.ipAddress}
                        </span>
                      )}
                      {entry.durationMs > 0 && (
                        <span className="tabular-nums">
                          {entry.durationMs}ms
                        </span>
                      )}
                      <span className="tabular-nums">
                        {formatRelativeTime(entry.createdAt)}
                      </span>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="space-y-3 border-t border-border-subtle bg-canvas px-6 py-4 sm:px-10">
                      <div className="grid grid-cols-1 gap-2 rounded-2xl border border-border-subtle bg-surface p-3.5 text-[11px] sm:grid-cols-2 lg:grid-cols-3">
                        <div>
                          <span className="text-content-muted">
                            Timestamp:{" "}
                          </span>
                          <code className="font-mono text-content-primary">
                            {new Date(entry.createdAt).toISOString()}
                          </code>
                        </div>
                        <div>
                          <span className="text-content-muted">Action: </span>
                          <code className="font-mono text-content-primary">
                            {entry.action}
                          </code>
                        </div>
                        <div>
                          <span className="text-content-muted">
                            Auth Type:{" "}
                          </span>
                          <code className="font-mono text-content-primary">
                            {entry.authType}
                          </code>
                        </div>
                        <div>
                          <span className="text-content-muted">
                            IP Address:{" "}
                          </span>
                          <code className="font-mono text-content-primary">
                            {entry.ipAddress || "—"}
                          </code>
                        </div>
                        <div>
                          <span className="text-content-muted">Target: </span>
                          <code className="font-mono text-content-primary">
                            {entry.targetType || entry.targetId
                              ? `${entry.targetType ?? "resource"}:${entry.targetId ?? "—"}`
                              : "—"}
                          </code>
                        </div>
                        <div>
                          <span className="text-content-muted">
                            Request ID:{" "}
                          </span>
                          <code className="font-mono text-content-primary">
                            {entry.requestId || "—"}
                          </code>
                        </div>
                        <div className="sm:col-span-2 lg:col-span-3">
                          <span className="text-content-muted">
                            User-Agent:{" "}
                          </span>
                          <code className="break-all font-mono text-content-secondary">
                            {entry.userAgent || "—"}
                          </code>
                        </div>
                      </div>

                      <div>
                        <div className="mb-1 text-[11px] font-medium text-content-secondary">
                          Arguments / Details (Secrets Automatically Redacted)
                        </div>
                        <pre className="overflow-x-auto rounded-xl border border-border-default bg-surface p-3 font-mono text-[11px] text-content-primary">
                          {entry.argsJson}
                        </pre>
                      </div>

                      {entry.errorMessage && (
                        <div>
                          <div className="mb-1 text-[11px] font-medium text-danger">
                            Error
                          </div>
                          <pre className="overflow-x-auto rounded-xl border border-danger-border bg-danger-subtle p-3 font-mono text-[11px] text-danger">
                            {entry.errorMessage}
                          </pre>
                        </div>
                      )}

                      {entry.outputPreview && (
                        <div>
                          <div className="mb-1 text-[11px] font-medium text-content-secondary">
                            Output Preview
                          </div>
                          <pre className="max-h-64 overflow-auto rounded-xl border border-border-default bg-surface p-3 font-mono text-[11px] text-content-secondary">
                            {entry.outputPreview}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <Pagination
        page={page}
        totalPages={totalPages}
        totalItems={total}
        limit={limit}
        onPageChange={setPage}
        onLimitChange={setLimit}
        itemName="events"
      />
    </div>
  );
}
