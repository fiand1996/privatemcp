import type {
  McpProviderKind,
  McpScope,
  ProviderStatus,
  ToolPrefixMode,
  UpstreamAuthType,
  UpstreamTransport,
} from "./enums.js";
import type { McpModuleDescriptor, McpToolParameter } from "./mcp.js";

export interface UpstreamToolPolicy {
  enabled: boolean;
  requiredScope: McpScope;
  readonlyAllowed: boolean;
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
  readOnlyHint: boolean;
  destructiveHint: boolean;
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
  status: ProviderStatus;
  lastError: string | null;
  lastSyncedAt: number | null;
  toolCount: number;
  enabledToolCount: number;
  readonlyToolCount: number;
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
}

export interface UpdateProviderToolPoliciesInput {
  policies: Record<string, UpstreamToolPolicy>;
}

export interface SyncProviderResult {
  ok: boolean;
  provider: UpstreamProviderDetail;
  discoveredCount: number;
  latencyMs: number;
  error?: string;
}
