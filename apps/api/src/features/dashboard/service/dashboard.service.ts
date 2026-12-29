import { and, eq, gte, lte } from "drizzle-orm";
import {
  AuditCategory,
  AuditStatus,
  DashboardAnalyticsRange,
  DashboardAttentionKind,
  DashboardAttentionSeverity,
  JobStatus,
  type AuditAuthType,
  type DashboardAnalyticsResponse,
  type DashboardAttentionItem,
  type DashboardProviderLatencyStat,
  type DashboardRuntimeResponse,
  type DashboardSummary,
  type DashboardTopClientStat,
  type DashboardTopToolStat,
  type DashboardTrafficBucket,
  type MetricsSummary,
  ProviderStatus,
  ServerStatus,
  UpstreamOAuthStatus,
  type UserProfile,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { db } from "../../../common/db/index.js";
import { auditLogs } from "../../audit/schema/audit.schema.js";
import { JobsService } from "../../jobs/service/jobs.service.js";
import { ServersService } from "../../servers/service/servers.service.js";
import { OAuthService } from "../../oauth/service/oauth.service.js";
import { ApiKeysService } from "../../api-keys/service/api-keys.service.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import { mcpProviders } from "../../providers/schema/providers.schema.js";
import { upstreamHttpPool } from "../../providers/drivers/upstream-http.driver.js";
import { stdioProviderPool } from "../../providers/drivers/stdio-pool.driver.js";
import { ProvidersService } from "../../providers/service/providers.service.js";
import { EndpointsService } from "../../endpoints/service/endpoints.service.js";

const API_KEY_EXPIRING_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

function computeLatencyStats(durations: number[]): {
  avgDurationMs: number;
  p95DurationMs: number;
} {
  if (durations.length === 0) {
    return { avgDurationMs: 0, p95DurationMs: 0 };
  }
  let sum = 0;
  for (const d of durations) sum += d;
  const sorted = [...durations].sort((a, b) => a - b);
  const p95Index = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil(sorted.length * 0.95) - 1),
  );
  return {
    avgDurationMs: Math.round(sum / durations.length),
    p95DurationMs: Math.round(sorted[p95Index]!),
  };
}

const SEVERITY_ORDER: Record<DashboardAttentionSeverity, number> = {
  [DashboardAttentionSeverity.DANGER]: 0,
  [DashboardAttentionSeverity.WARNING]: 1,
  [DashboardAttentionSeverity.INFO]: 2,
};

const KIND_ORDER: Record<DashboardAttentionKind, number> = {
  [DashboardAttentionKind.PROVIDER_OAUTH_EXPIRED]: 0,
  [DashboardAttentionKind.PROVIDER_OAUTH_ERROR]: 1,
  [DashboardAttentionKind.PROVIDER_ERROR]: 2,
  [DashboardAttentionKind.SERVER_OFFLINE]: 3,
  [DashboardAttentionKind.PROVIDER_TOOL_DRIFT]: 4,
  [DashboardAttentionKind.PROVIDER_OAUTH_PENDING]: 5,
  [DashboardAttentionKind.API_KEY_EXPIRING]: 6,
  [DashboardAttentionKind.PROVIDER_TOOLS_PENDING]: 7,
};

function sanitizeAttentionDetail(raw: string | null | undefined, fallback: string): string {
  if (!raw || !raw.trim()) return fallback;
  const cleaned = raw
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [REDACTED]")
    .replace(/\bpmcp_k_[A-Za-z0-9_-]+/g, "[REDACTED]")
    .replace(
      /(access_token|refresh_token|client_secret|password|authorization)\s*[:=]\s*\S+/gi,
      "$1=[REDACTED]",
    )
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return fallback;
  return cleaned.length > 180 ? `${cleaned.slice(0, 177)}...` : cleaned;
}

function formatExpiryRemaining(expiresAt: number, now: number): string {
  const diffMs = Math.max(0, expiresAt - now);
  const hours = Math.ceil(diffMs / (60 * 60 * 1000));
  if (hours <= 1) return "in less than 1 hour";
  if (hours < 24) return `in ${hours} hours`;
  const days = Math.ceil(diffMs / (24 * 60 * 60 * 1000));
  return days === 1 ? "in 1 day" : `in ${days} days`;
}

export class DashboardService {
  static getAttentionItems(
    user?: UserProfile,
    allServers = ServersService.list(),
  ): DashboardAttentionItem[] {
    const now = Date.now();
    const items: DashboardAttentionItem[] = [];

    const enabledProviders = ProvidersService.list().filter((p) => p.enabled);
    for (const provider of enabledProviders) {
      const targetPath = `/providers/${provider.id}`;

      if (provider.oauth) {
        if (provider.oauth.status === UpstreamOAuthStatus.EXPIRED) {
          items.push({
            id: `provider_oauth_expired:${provider.id}`,
            kind: DashboardAttentionKind.PROVIDER_OAUTH_EXPIRED,
            severity: DashboardAttentionSeverity.DANGER,
            title: `${provider.name}: OAuth token expired`,
            detail: sanitizeAttentionDetail(
              provider.oauth.lastError,
              "Upstream OAuth 2.1 credentials expired. Reconnect to restore tool access.",
            ),
            targetPath,
            updatedAt: provider.updatedAt,
          });
        } else if (provider.oauth.status === UpstreamOAuthStatus.ERROR) {
          items.push({
            id: `provider_oauth_error:${provider.id}`,
            kind: DashboardAttentionKind.PROVIDER_OAUTH_ERROR,
            severity: DashboardAttentionSeverity.DANGER,
            title: `${provider.name}: OAuth connection error`,
            detail: sanitizeAttentionDetail(
              provider.oauth.lastError,
              "Upstream OAuth 2.1 authentication failed. Check configuration and reconnect.",
            ),
            targetPath,
            updatedAt: provider.updatedAt,
          });
        } else if (
          provider.oauth.status === UpstreamOAuthStatus.PENDING_AUTHORIZATION
        ) {
          items.push({
            id: `provider_oauth_pending:${provider.id}`,
            kind: DashboardAttentionKind.PROVIDER_OAUTH_PENDING,
            severity: DashboardAttentionSeverity.WARNING,
            title: `${provider.name}: OAuth authorization required`,
            detail:
              "Complete OAuth 2.1 authorization before syncing or invoking tools from this provider.",
            targetPath,
            updatedAt: provider.updatedAt,
          });
        }
      }

      if (provider.status === ProviderStatus.ERROR) {
        items.push({
          id: `provider_error:${provider.id}`,
          kind: DashboardAttentionKind.PROVIDER_ERROR,
          severity: DashboardAttentionSeverity.DANGER,
          title: `${provider.name}: Provider error`,
          detail: sanitizeAttentionDetail(
            provider.lastError,
            "Upstream MCP provider failed its last sync or connection check.",
          ),
          targetPath,
          updatedAt: provider.updatedAt,
        });
      }

      if (provider.driftedToolCount > 0) {
        const count = provider.driftedToolCount;
        items.push({
          id: `provider_tool_drift:${provider.id}`,
          kind: DashboardAttentionKind.PROVIDER_TOOL_DRIFT,
          severity: DashboardAttentionSeverity.WARNING,
          title: `${provider.name}: ${count} drifted tool${count === 1 ? "" : "s"}`,
          detail:
            "Upstream tool definitions changed since last approval. Review and re-approve before resuming.",
          targetPath,
          count,
          updatedAt: provider.lastSyncedAt ?? provider.updatedAt,
        });
      }

      if (provider.pendingToolCount > 0) {
        const count = provider.pendingToolCount;
        items.push({
          id: `provider_tools_pending:${provider.id}`,
          kind: DashboardAttentionKind.PROVIDER_TOOLS_PENDING,
          severity: DashboardAttentionSeverity.INFO,
          title: `${provider.name}: ${count} pending tool${count === 1 ? "" : "s"}`,
          detail:
            "Newly discovered upstream tools are awaiting admin approval before exposure.",
          targetPath,
          count,
          updatedAt: provider.lastSyncedAt ?? provider.updatedAt,
        });
      }
    }

    const problemServers = allServers.filter(
      (s) =>
        s.enabled &&
        (s.status === ServerStatus.OFFLINE || s.status === ServerStatus.ERROR),
    );
    for (const server of problemServers) {
      items.push({
        id: `server_offline:${server.id}`,
        kind: DashboardAttentionKind.SERVER_OFFLINE,
        severity: DashboardAttentionSeverity.DANGER,
        title: `${server.name}: Server unreachable`,
        detail: sanitizeAttentionDetail(
          server.lastError,
          "Enabled server failed its last connectivity check.",
        ),
        targetPath: "/providers/server-ops",
        updatedAt: server.lastCheckedAt ?? server.updatedAt,
      });
    }

    const expiringKeys = ApiKeysService.listExpiringWithin(
      API_KEY_EXPIRING_WINDOW_MS,
      user,
    );
    for (const key of expiringKeys) {
      items.push({
        id: `api_key_expiring:${key.id}`,
        kind: DashboardAttentionKind.API_KEY_EXPIRING,
        severity: DashboardAttentionSeverity.WARNING,
        title: `API key "${key.name}" expiring soon`,
        detail: `Expires ${formatExpiryRemaining(key.expiresAt, now)}. Rotate or issue a replacement key.`,
        targetPath: "/access?tab=api-keys",
        updatedAt: key.expiresAt,
      });
    }

    return items.sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      if (sevDiff !== 0) return sevDiff;
      const kindDiff = KIND_ORDER[a.kind] - KIND_ORDER[b.kind];
      if (kindDiff !== 0) return kindDiff;
      const timeDiff = (b.updatedAt ?? 0) - (a.updatedAt ?? 0);
      if (timeDiff !== 0) return timeDiff;
      return a.title.localeCompare(b.title);
    });
  }

  static getSummary(user?: UserProfile): DashboardSummary {
    const allServers = ServersService.list();
    const clients = OAuthService.listClients();
    const activeTokens = OAuthService.countActiveTokens();
    const apiKeyCounts = ApiKeysService.getCounts();
    const auditStats = AuditService.stats();
    const recentLogs = AuditService.list({ limit: 15, offset: 0 }).items;
    const attention = this.getAttentionItems(user, allServers);

    return {
      servers: {
        total: allServers.length,
        online: allServers.filter((s) => s.status === ServerStatus.ONLINE)
          .length,
        enabled: allServers.filter((s) => s.enabled).length,
      },
      oauth: {
        activeTokens,
        registeredClients: clients.length,
      },
      apiKeys: apiKeyCounts,
      audit: auditStats,
      recentLogs,
      modules: McpService.listModules(),
      tools: McpService.getToolCatalog(),
      attention,
    };
  }

  static getMetricsSummary(): MetricsSummary {
    const allServers = ServersService.list();
    const activeTokens = OAuthService.countActiveTokens();
    const apiKeyCounts = ApiKeysService.getCounts();
    const auditStats = AuditService.stats();
    const tools = McpService.getToolCatalog();
    const readonlyTools = tools.filter((t) => t.readonlyAvailable).length;
    const builtinCount = McpService.listBuiltinModules().length;
    const upstreams = ProvidersService.list();
    const onlineUpstreams = upstreams.filter(
      (p) => p.enabled && p.status === ProviderStatus.ONLINE,
    ).length;
    const customEndpoints = EndpointsService.list().items;
    const activeCustomEndpoints = customEndpoints.filter((e) => e.enabled).length;
    const successRate =
      auditStats.total > 0
        ? Math.round((auditStats.success / auditStats.total) * 100)
        : 100;

    return {
      status: "ok",
      version: CONFIG.APP_VERSION,
      timestamp: Date.now(),
      tools: {
        total: tools.length,
        readonly: readonlyTools,
        mutating: tools.length - readonlyTools,
      },
      providers: {
        total: builtinCount + upstreams.length,
        online: builtinCount + onlineUpstreams,
        builtin: builtinCount,
        upstream: upstreams.length,
      },
      endpoints: {
        total: customEndpoints.length,
        active: activeCustomEndpoints,
      },
      servers: {
        total: allServers.length,
        online: allServers.filter((s) => s.status === ServerStatus.ONLINE)
          .length,
        enabled: allServers.filter((s) => s.enabled).length,
      },
      credentials: {
        active: apiKeyCounts.active + activeTokens,
        apiKeys: apiKeyCounts.active,
        oauthTokens: activeTokens,
      },
      calls: {
        last24h: auditStats.last24h,
        total: auditStats.total,
        success: auditStats.success,
        error: auditStats.error,
        denied: auditStats.denied,
        successRate,
      },
    };
  }

  static getAnalytics(
    range: DashboardAnalyticsRange = DashboardAnalyticsRange.LAST_24H,
    nowMs = Date.now(),
  ): DashboardAnalyticsResponse {
    const is7d = range === DashboardAnalyticsRange.LAST_7D;
    const bucketSizeMs = is7d ? DAY_MS : HOUR_MS;
    const bucketCount = is7d ? 7 : 24;
    const currentBucketStart = Math.floor(nowMs / bucketSizeMs) * bucketSizeMs;
    const from = currentBucketStart - (bucketCount - 1) * bucketSizeMs;
    const to = nowMs;

    const buckets: DashboardTrafficBucket[] = Array.from(
      { length: bucketCount },
      (_, idx) => ({
        bucketStart: from + idx * bucketSizeMs,
        total: 0,
        success: 0,
        error: 0,
        denied: 0,
      }),
    );

    const rows = db
      .select({
        toolName: auditLogs.toolName,
        providerId: auditLogs.providerId,
        clientName: auditLogs.clientName,
        authType: auditLogs.authType,
        status: auditLogs.status,
        durationMs: auditLogs.durationMs,
        createdAt: auditLogs.createdAt,
      })
      .from(auditLogs)
      .where(
        and(
          eq(auditLogs.category, AuditCategory.TOOL_CALL),
          gte(auditLogs.createdAt, from),
          lte(auditLogs.createdAt, to),
        ),
      )
      .all();

    let totalSuccess = 0;
    let totalError = 0;
    let totalDenied = 0;
    const allDurations: number[] = [];

    const toolAgg = new Map<
      string,
      {
        toolName: string;
        providerId: string | null;
        calls: number;
        errorCount: number;
        deniedCount: number;
        durations: number[];
      }
    >();
    const clientAgg = new Map<
      string,
      {
        clientName: string;
        authType: AuditAuthType;
        calls: number;
        errorCount: number;
        deniedCount: number;
      }
    >();
    const providerAgg = new Map<
      string,
      {
        providerId: string;
        calls: number;
        errorCount: number;
        deniedCount: number;
        durations: number[];
      }
    >();

    for (const row of rows) {
      const duration = Math.max(
        0,
        Number.isFinite(row.durationMs) ? row.durationMs : 0,
      );
      allDurations.push(duration);

      const isSuccess = row.status === AuditStatus.SUCCESS;
      const isError = row.status === AuditStatus.ERROR;
      const isDenied = row.status === AuditStatus.DENIED;

      if (isSuccess) totalSuccess += 1;
      else if (isError) totalError += 1;
      else if (isDenied) totalDenied += 1;

      const bucketIdx = Math.floor((row.createdAt - from) / bucketSizeMs);
      if (bucketIdx >= 0 && bucketIdx < bucketCount) {
        const bucket = buckets[bucketIdx]!;
        bucket.total += 1;
        if (isSuccess) bucket.success += 1;
        else if (isError) bucket.error += 1;
        else if (isDenied) bucket.denied += 1;
      }

      const providerId = row.providerId?.trim() || null;
      const toolKey = `${providerId ?? ""}::${row.toolName}`;
      let toolEntry = toolAgg.get(toolKey);
      if (!toolEntry) {
        toolEntry = {
          toolName: row.toolName,
          providerId,
          calls: 0,
          errorCount: 0,
          deniedCount: 0,
          durations: [],
        };
        toolAgg.set(toolKey, toolEntry);
      }
      toolEntry.calls += 1;
      if (isError) toolEntry.errorCount += 1;
      if (isDenied) toolEntry.deniedCount += 1;
      toolEntry.durations.push(duration);

      const clientName = row.clientName?.trim() || "Unknown client";
      const clientKey = `${row.authType}::${clientName}`;
      let clientEntry = clientAgg.get(clientKey);
      if (!clientEntry) {
        clientEntry = {
          clientName,
          authType: row.authType,
          calls: 0,
          errorCount: 0,
          deniedCount: 0,
        };
        clientAgg.set(clientKey, clientEntry);
      }
      clientEntry.calls += 1;
      if (isError) clientEntry.errorCount += 1;
      if (isDenied) clientEntry.deniedCount += 1;

      const providerKey = providerId ?? "unknown";
      let provEntry = providerAgg.get(providerKey);
      if (!provEntry) {
        provEntry = {
          providerId: providerKey,
          calls: 0,
          errorCount: 0,
          deniedCount: 0,
          durations: [],
        };
        providerAgg.set(providerKey, provEntry);
      }
      provEntry.calls += 1;
      if (isError) provEntry.errorCount += 1;
      if (isDenied) provEntry.deniedCount += 1;
      provEntry.durations.push(duration);
    }

    const totalLatency = computeLatencyStats(allDurations);

    const topTools: DashboardTopToolStat[] = Array.from(toolAgg.values())
      .map((entry) => {
        const latency = computeLatencyStats(entry.durations);
        return {
          toolName: entry.toolName,
          providerId: entry.providerId,
          calls: entry.calls,
          errorCount: entry.errorCount,
          deniedCount: entry.deniedCount,
          avgDurationMs: latency.avgDurationMs,
          p95DurationMs: latency.p95DurationMs,
        };
      })
      .sort((a, b) => {
        if (b.calls !== a.calls) return b.calls - a.calls;
        if (b.avgDurationMs !== a.avgDurationMs) {
          return b.avgDurationMs - a.avgDurationMs;
        }
        return a.toolName.localeCompare(b.toolName);
      })
      .slice(0, 10);

    const topClients: DashboardTopClientStat[] = Array.from(clientAgg.values())
      .sort((a, b) => {
        if (b.calls !== a.calls) return b.calls - a.calls;
        return a.clientName.localeCompare(b.clientName);
      })
      .slice(0, 10);

    const providers: DashboardProviderLatencyStat[] = Array.from(
      providerAgg.values(),
    )
      .map((entry) => {
        const latency = computeLatencyStats(entry.durations);
        return {
          providerId: entry.providerId,
          calls: entry.calls,
          errorCount: entry.errorCount,
          deniedCount: entry.deniedCount,
          avgDurationMs: latency.avgDurationMs,
          p95DurationMs: latency.p95DurationMs,
        };
      })
      .sort((a, b) => {
        if (b.calls !== a.calls) return b.calls - a.calls;
        return a.providerId.localeCompare(b.providerId);
      })
      .slice(0, 10);

    return {
      range,
      from,
      to,
      bucketSizeMs,
      totals: {
        calls: rows.length,
        success: totalSuccess,
        error: totalError,
        denied: totalDenied,
        avgDurationMs: totalLatency.avgDurationMs,
        p95DurationMs: totalLatency.p95DurationMs,
      },
      buckets,
      topTools,
      topClients,
      providers,
    };
  }

  static getRuntime(user: UserProfile): DashboardRuntimeResponse {
    const rawHttp = upstreamHttpPool.listActiveSessions();
    const rawStdio = stdioProviderPool.listActiveSessions();

    const providerMetaMap = new Map(
      db
        .select({
          id: mcpProviders.id,
          name: mcpProviders.name,
          slug: mcpProviders.slug,
        })
        .from(mcpProviders)
        .all()
        .map((p) => [p.id, p]),
    );

    const httpSessions = rawHttp.map((session) => {
      const meta = providerMetaMap.get(session.providerId);
      return {
        providerId: session.providerId,
        providerName: meta?.name ?? session.providerId,
        providerSlug: meta?.slug ?? null,
        transport: session.transport,
        connectedAt: session.connectedAt,
        lastUsedAt: session.lastUsedAt,
        idleTimeoutMs: session.idleTimeoutMs,
      };
    });

    const stdioProcesses = rawStdio.map((proc) => {
      const meta = providerMetaMap.get(proc.providerId);
      return {
        providerId: proc.providerId,
        providerName: meta?.name ?? proc.providerId,
        providerSlug: meta?.slug ?? null,
        transport: proc.transport,
        pid: proc.pid,
        connectedAt: proc.connectedAt,
        lastUsedAt: proc.lastUsedAt,
        idleTimeoutMs: proc.idleTimeoutMs,
      };
    });

    const allJobs = JobsService.listForDashboard(user);
    const runningJobs = allJobs.filter((j) => j.status === JobStatus.RUNNING);
    const recentFinished = allJobs
      .filter((j) => j.status !== JobStatus.RUNNING)
      .slice(0, Math.max(0, 25 - runningJobs.length));

    return {
      httpSessions,
      stdioProcesses,
      jobs: [...runningJobs, ...recentFinished],
      timestamp: Date.now(),
    };
  }
}
