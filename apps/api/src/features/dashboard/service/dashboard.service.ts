import {
  DashboardAttentionKind,
  DashboardAttentionSeverity,
  type DashboardAttentionItem,
  type DashboardSummary,
  type MetricsSummary,
  ProviderStatus,
  ServerStatus,
  UpstreamOAuthStatus,
  type UserProfile,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { ServersService } from "../../servers/service/servers.service.js";
import { OAuthService } from "../../oauth/service/oauth.service.js";
import { ApiKeysService } from "../../api-keys/service/api-keys.service.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import { ProvidersService } from "../../providers/service/providers.service.js";
import { EndpointsService } from "../../endpoints/service/endpoints.service.js";

const API_KEY_EXPIRING_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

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
}
