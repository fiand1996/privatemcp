import {
  DashboardSummary,
  MetricsSummary,
  ProviderStatus,
  ServerStatus,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { ServersService } from "../../servers/service/servers.service.js";
import { OAuthService } from "../../oauth/service/oauth.service.js";
import { ApiKeysService } from "../../api-keys/service/api-keys.service.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import { ProvidersService } from "../../providers/service/providers.service.js";
import { EndpointsService } from "../../endpoints/service/endpoints.service.js";

export class DashboardService {
  static getSummary(): DashboardSummary {
    const allServers = ServersService.list();
    const clients = OAuthService.listClients();
    const activeTokens = OAuthService.countActiveTokens();
    const apiKeyCounts = ApiKeysService.getCounts();
    const auditStats = AuditService.stats();
    const recentLogs = AuditService.list({ limit: 15, offset: 0 }).items;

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
