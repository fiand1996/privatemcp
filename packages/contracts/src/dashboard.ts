import type { AuditLogEntry, AuditStats } from "./audit.js";
import type { McpModuleDescriptor, McpToolDescriptor } from "./mcp.js";

export type {
  McpModuleDescriptor,
  McpToolDescriptor,
  McpToolParameter,
  McpToolRisk,
} from "./mcp.js";

export interface DashboardSummary {
  servers: {
    total: number;
    online: number;
    enabled: number;
  };
  oauth: {
    activeTokens: number;
    registeredClients: number;
  };
  apiKeys: {
    active: number;
    total: number;
  };
  audit: AuditStats;
  recentLogs: AuditLogEntry[];
  modules: McpModuleDescriptor[];
  tools: McpToolDescriptor[];
}

export interface MetricsSummary {
  status: "ok";
  version: string;
  timestamp: number;
  tools: {
    total: number;
    readonly: number;
    mutating: number;
  };
  providers: {
    total: number;
    online: number;
    builtin: number;
    upstream: number;
  };
  endpoints: {
    total: number;
    active: number;
  };
  servers: {
    total: number;
    online: number;
    enabled: number;
  };
  credentials: {
    active: number;
    apiKeys: number;
    oauthTokens: number;
  };
  calls: {
    last24h: number;
    total: number;
    success: number;
    error: number;
    denied: number;
    successRate: number;
  };
}
