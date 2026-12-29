import type { AuditLogEntry, AuditStats } from "./audit.js";
import type {
  AuditAuthType,
  DashboardAnalyticsRange,
  DashboardAttentionKind,
  DashboardAttentionSeverity,
  UpstreamTransport,
} from "./enums.js";
import type { AsyncJobRecord } from "./jobs.js";
import type { McpModuleDescriptor, McpToolDescriptor } from "./mcp.js";

export type {
  McpModuleDescriptor,
  McpToolDescriptor,
  McpToolParameter,
  McpToolRisk,
} from "./mcp.js";

export interface DashboardAttentionItem {
  id: string;
  kind: DashboardAttentionKind;
  severity: DashboardAttentionSeverity;
  title: string;
  detail: string;
  targetPath: string;
  count?: number;
  updatedAt?: number | null;
}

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
  attention: DashboardAttentionItem[];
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

export interface DashboardTrafficBucket {
  bucketStart: number;
  total: number;
  success: number;
  error: number;
  denied: number;
}

export interface DashboardTopToolStat {
  toolName: string;
  providerId: string | null;
  calls: number;
  errorCount: number;
  deniedCount: number;
  avgDurationMs: number;
  p95DurationMs: number;
}

export interface DashboardTopClientStat {
  clientName: string;
  authType: AuditAuthType;
  calls: number;
  errorCount: number;
  deniedCount: number;
}

export interface DashboardProviderLatencyStat {
  providerId: string;
  calls: number;
  errorCount: number;
  deniedCount: number;
  avgDurationMs: number;
  p95DurationMs: number;
}

export interface DashboardAnalyticsResponse {
  range: DashboardAnalyticsRange;
  from: number;
  to: number;
  bucketSizeMs: number;
  totals: {
    calls: number;
    success: number;
    error: number;
    denied: number;
    avgDurationMs: number;
    p95DurationMs: number;
  };
  buckets: DashboardTrafficBucket[];
  topTools: DashboardTopToolStat[];
  topClients: DashboardTopClientStat[];
  providers: DashboardProviderLatencyStat[];
}

export interface RuntimeHttpPoolSession {
  providerId: string;
  providerName: string;
  providerSlug: string | null;
  transport: UpstreamTransport.STREAMABLE_HTTP | UpstreamTransport.SSE;
  connectedAt: number;
  lastUsedAt: number;
  idleTimeoutMs: number;
}

export interface RuntimeStdioPoolProcess {
  providerId: string;
  providerName: string;
  providerSlug: string | null;
  transport: UpstreamTransport.STDIO;
  pid: number | null;
  connectedAt: number;
  lastUsedAt: number;
  idleTimeoutMs: number;
}

export interface DashboardRuntimeResponse {
  httpSessions: RuntimeHttpPoolSession[];
  stdioProcesses: RuntimeStdioPoolProcess[];
  jobs: AsyncJobRecord[];
  timestamp: number;
}

export interface EvictProviderPoolResult {
  ok: true;
  providerId: string;
  providerSlug: string;
  evicted: boolean;
}
