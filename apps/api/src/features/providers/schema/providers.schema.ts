import { sqliteTable, text, integer, index } from "drizzle-orm/sqlite-core";
import {
  MCP_PROVIDER_KINDS,
  McpProviderKind,
  PROVIDER_STATUSES,
  ProviderStatus,
  TOOL_PREFIX_MODES,
  ToolPrefixMode,
  UPSTREAM_AUTH_TYPES,
  UPSTREAM_TRANSPORTS,
  UpstreamAuthType,
  UpstreamTransport,
} from "@repo/contracts";

export const mcpProviders = sqliteTable(
  "mcp_providers",
  {
    id: text("id").primaryKey(),
    slug: text("slug").notNull().unique(),
    name: text("name").notNull(),
    description: text("description").notNull().default(""),
    kind: text("kind", { enum: MCP_PROVIDER_KINDS })
      .notNull()
      .default(McpProviderKind.UPSTREAM_HTTP),
    transport: text("transport", { enum: UPSTREAM_TRANSPORTS })
      .notNull()
      .default(UpstreamTransport.STREAMABLE_HTTP),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    url: text("url"),
    authType: text("auth_type", { enum: UPSTREAM_AUTH_TYPES })
      .notNull()
      .default(UpstreamAuthType.NONE),
    authHeaderName: text("auth_header_name"),
    encryptedAuthJson: text("encrypted_auth_json"),
    oauthMetaJson: text("oauth_meta_json"),
    allowPrivateNetwork: integer("allow_private_network", { mode: "boolean" })
      .notNull()
      .default(false),
    timeoutMs: integer("timeout_ms").notNull().default(30000),
    command: text("command"),
    argsJson: text("args_json").notNull().default("[]"),
    cwd: text("cwd"),
    encryptedEnvJson: text("encrypted_env_json"),
    envKeysJson: text("env_keys_json").notNull().default("[]"),
    idleTimeoutMs: integer("idle_timeout_ms").notNull().default(300000),
    prefixMode: text("prefix_mode", { enum: TOOL_PREFIX_MODES })
      .notNull()
      .default(ToolPrefixMode.AUTO),
    toolPrefix: text("tool_prefix").notNull(),
    autoEnableNewTools: integer("auto_enable_new_tools", { mode: "boolean" })
      .notNull()
      .default(true),
    cachedToolsJson: text("cached_tools_json").notNull().default("[]"),
    toolPoliciesJson: text("tool_policies_json").notNull().default("{}"),
    status: text("status", { enum: PROVIDER_STATUSES })
      .notNull()
      .default(ProviderStatus.UNKNOWN),
    lastError: text("last_error"),
    lastSyncedAt: integer("last_synced_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("mcp_providers_enabled_idx").on(table.enabled),
    index("mcp_providers_kind_idx").on(table.kind),
  ],
);

export const upstreamOAuthStates = sqliteTable(
  "upstream_oauth_states",
  {
    stateHash: text("state_hash").primaryKey(),
    providerId: text("provider_id").notNull(),
    userId: text("user_id").notNull(),
    userName: text("user_name").notNull(),
    encryptedCodeVerifier: text("encrypted_code_verifier").notNull(),
    redirectUri: text("redirect_uri").notNull(),
    resource: text("resource").notNull(),
    tokenUrl: text("token_url").notNull(),
    clientId: text("client_id").notNull(),
    encryptedClientSecret: text("encrypted_client_secret"),
    tokenEndpointAuthMethod: text("token_endpoint_auth_method").notNull(),
    scopes: text("scopes"),
    expiresAt: integer("expires_at").notNull(),
    usedAt: integer("used_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("upstream_oauth_states_provider_idx").on(table.providerId),
    index("upstream_oauth_states_expires_idx").on(table.expiresAt),
  ],
);
