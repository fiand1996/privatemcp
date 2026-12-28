import type {
  McpProviderKind,
  McpScope,
  ProviderStatus,
  ToolDriftChangeKind,
  ToolPrefixMode,
  UpstreamAuthType,
  UpstreamToolReviewStatus,
  UpstreamTransport,
} from "./enums.js";
import type { McpModuleDescriptor, McpToolParameter } from "./mcp.js";

export interface UpstreamToolDriftInfo {
  previousFingerprint: string;
  currentFingerprint: string;
  changedFields: ToolDriftChangeKind[];
  detectedAt: number;
  previousTitle?: string;
  previousDescription?: string;
  previousAnnotations?: DiscoveredUpstreamTool["annotations"];
  previousInputSchema?: Record<string, unknown>;
}

export interface UpstreamToolPolicy {
  enabled: boolean;
  requiredScope: McpScope;
  readonlyAllowed: boolean;
  reviewStatus?: UpstreamToolReviewStatus;
  approvedFingerprint?: string;
  approvedAt?: number;
  drift?: UpstreamToolDriftInfo | null;
}

export interface DiscoveredUpstreamTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
}

export interface UpstreamProviderToolItem {
  originalName: string;
  exposedName: string;
  title: string;
  description: string;
  parameters: McpToolParameter[];
  inputSchema: Record<string, unknown>;
  annotations?: DiscoveredUpstreamTool["annotations"];
  readOnlyHint: boolean;
  destructiveHint: boolean;
  fingerprint: string;
  reviewStatus: UpstreamToolReviewStatus;
  drift: UpstreamToolDriftInfo | null;
  policy: UpstreamToolPolicy;
}

export interface UpstreamProviderRecord {
  id: string;
  slug: string;
  name: string;
  description: string;
  kind: McpProviderKind;
  transport: UpstreamTransport;
  enabled: boolean;
  url: string | null;
  authType: UpstreamAuthType;
  authHeaderName: string | null;
  hasSecretConfig: boolean;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
  command: string | null;
  args: string[];
  cwd: string | null;
  envKeys: string[];
  idleTimeoutMs: number;
  prefixMode: ToolPrefixMode;
  toolPrefix: string;
  autoEnableNewTools: boolean;
  status: ProviderStatus;
  lastError: string | null;
  lastSyncedAt: number | null;
  toolCount: number;
  enabledToolCount: number;
  readonlyToolCount: number;
  pendingToolCount: number;
  driftedToolCount: number;
  createdAt: number;
  updatedAt: number;
}

export interface UpstreamProviderDetail extends UpstreamProviderRecord {
  tools: UpstreamProviderToolItem[];
  stderrTail: string[];
}

export interface ProvidersListResponse {
  items: UpstreamProviderRecord[];
  builtinModules: McpModuleDescriptor[];
  stdioEnabled: boolean;
}

export interface CreateUpstreamProviderInput {
  slug: string;
  name: string;
  description?: string;
  transport: UpstreamTransport;
  enabled?: boolean;
  url?: string;
  authType?: UpstreamAuthType;
  authHeaderName?: string;
  authSecret?: string;
  customHeaders?: Record<string, string>;
  allowPrivateNetwork?: boolean;
  timeoutMs?: number;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  idleTimeoutMs?: number;
  prefixMode?: ToolPrefixMode;
  toolPrefix?: string;
  autoEnableNewTools?: boolean;
}

export interface UpdateUpstreamProviderInput {
  name?: string;
  description?: string;
  transport?: UpstreamTransport;
  enabled?: boolean;
  url?: string;
  authType?: UpstreamAuthType;
  authHeaderName?: string;
  authSecret?: string;
  customHeaders?: Record<string, string>;
  clearSecretConfig?: boolean;
  allowPrivateNetwork?: boolean;
  timeoutMs?: number;
  command?: string;
  args?: string[];
  cwd?: string | null;
  env?: Record<string, string>;
  clearEnv?: boolean;
  idleTimeoutMs?: number;
  prefixMode?: ToolPrefixMode;
  toolPrefix?: string;
  autoEnableNewTools?: boolean;
}

export interface UpdateProviderToolPoliciesInput {
  policies: Record<string, UpstreamToolPolicy>;
}

export interface ApproveProviderToolsInput {
  toolNames?: string[];
  approveAll?: boolean;
  enable?: boolean;
}

export interface SyncProviderToolDriftSummary {
  toolName: string;
  changedFields: ToolDriftChangeKind[];
  paused: boolean;
}

export interface SyncProviderResult {
  ok: boolean;
  provider: UpstreamProviderDetail;
  discoveredCount: number;
  newToolCount: number;
  driftedTools: SyncProviderToolDriftSummary[];
  removedToolCount: number;
  latencyMs: number;
  error?: string;
}
