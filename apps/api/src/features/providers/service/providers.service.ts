import crypto from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { desc, eq } from "drizzle-orm";
import {
  AuditAuthType,
  AuditCategory,
  AuditStatus,
  McpAuthType,
  McpProviderKind,
  McpScope,
  ProviderStatus,
  SseEventType,
  ToolDriftChangeKind,
  ToolPrefixMode,
  UpstreamAuthType,
  UpstreamOAuthStatus,
  UpstreamToolReviewStatus,
  UpstreamTransport,
  type DiscoveredUpstreamTool,
  type EvictProviderPoolResult,
  type McpModuleDescriptor,
  type McpToolDescriptor,
  type McpToolRisk,
  type SyncProviderResult,
  type SyncProviderToolDriftSummary,
  type UpstreamProviderDetail,
  type UpstreamProviderRecord,
  type UpstreamProviderToolItem,
  type UpstreamToolDriftInfo,
  type UpstreamToolPolicy,
  type UserProfile,
} from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import { CONFIG } from "../../../common/config/index.js";
import {
  decryptSecret,
  encryptSecret,
  randomId,
} from "../../../common/crypto/index.js";
import {
  AppError,
  ForbiddenError,
  NotFoundError,
} from "../../../common/errors/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import { AuditService } from "../../audit/service/audit.service.js";
import type { VerifiedMcpToken } from "../../oauth/service/oauth.service.js";
import type {
  McpMountOptions,
  McpMountResult,
  McpProvider,
} from "../../mcp/core/types.js";
import { isToolAllowedByMountOptions } from "../../mcp/core/registry.js";
import { mcpProviders, upstreamOAuthStates } from "../schema/providers.schema.js";
import {
  decryptProviderAuthPayload,
  encryptProviderAuthPayload,
  isOAuthUpstreamAuthType,
  mergeOAuthMetaOnSave,
  parseStoredOAuthMeta,
  toUpstreamOAuthSummary,
  UpstreamOAuthService,
  validateOAuthConfigUrls,
  type EncryptedProviderAuthPayload,
} from "./upstream-oauth.service.js";
import { assertSafeUpstreamUrl } from "../drivers/ssrf.js";
import {
  jsonSchemaToToolParameters,
  jsonSchemaToZodObject,
} from "../drivers/json-schema-zod.js";
import {
  UpstreamHttpDriver,
  upstreamHttpPool,
  type DecryptedHttpAuthConfig,
  type UpstreamHttpConnectionConfig,
} from "../drivers/upstream-http.driver.js";
import {
  stdioProviderPool,
  type StdioConnectionConfig,
} from "../drivers/stdio-pool.driver.js";
import type {
  ApproveProviderToolsDto,
  CreateUpstreamProviderDto,
  UpdateProviderToolPoliciesDto,
  UpdateUpstreamProviderDto,
} from "../dto/providers.dto.js";

const RESERVED_SLUGS = new Set(["server-ops", "builtin", "new"]);

type ProviderRow = typeof mcpProviders.$inferSelect;

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        out[key] = canonicalizeValue(v);
      }
    }
    return out;
  }
  return value;
}

export function computeToolFingerprint(tool: DiscoveredUpstreamTool): string {
  const payload = {
    title: tool.title ?? "",
    description: tool.description ?? "",
    inputSchema: canonicalizeValue(tool.inputSchema ?? {}),
    annotations: canonicalizeValue(tool.annotations ?? {}),
  };
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(payload))
    .digest("hex");
}

function detectToolDriftFields(
  baseline: {
    title?: string;
    description?: string;
    inputSchema?: Record<string, unknown>;
    annotations?: DiscoveredUpstreamTool["annotations"];
  },
  current: DiscoveredUpstreamTool,
): ToolDriftChangeKind[] {
  const changed: ToolDriftChangeKind[] = [];
  if ((baseline.title ?? "") !== (current.title ?? "")) {
    changed.push(ToolDriftChangeKind.TITLE);
  }
  if ((baseline.description ?? "") !== (current.description ?? "")) {
    changed.push(ToolDriftChangeKind.DESCRIPTION);
  }
  if (
    JSON.stringify(canonicalizeValue(baseline.inputSchema ?? {})) !==
    JSON.stringify(canonicalizeValue(current.inputSchema ?? {}))
  ) {
    changed.push(ToolDriftChangeKind.INPUT_SCHEMA);
  }
  if (
    JSON.stringify(canonicalizeValue(baseline.annotations ?? {})) !==
    JSON.stringify(canonicalizeValue(current.annotations ?? {}))
  ) {
    changed.push(ToolDriftChangeKind.ANNOTATIONS);
  }
  if (changed.length === 0) {
    changed.push(ToolDriftChangeKind.INPUT_SCHEMA);
  }
  return changed;
}

function resolveReviewStatus(policy: UpstreamToolPolicy): UpstreamToolReviewStatus {
  if (policy.reviewStatus) {
    return policy.reviewStatus;
  }
  if (policy.drift) {
    return UpstreamToolReviewStatus.DRIFTED;
  }
  return UpstreamToolReviewStatus.APPROVED;
}

function defaultPolicyForTool(
  tool: DiscoveredUpstreamTool,
  autoEnableNewTools = true,
): UpstreamToolPolicy {
  const isReadOnly = tool.annotations?.readOnlyHint === true;
  return {
    enabled: autoEnableNewTools,
    requiredScope: isReadOnly ? McpScope.READ : McpScope.WRITE,
    readonlyAllowed: isReadOnly,
    reviewStatus: autoEnableNewTools
      ? UpstreamToolReviewStatus.APPROVED
      : UpstreamToolReviewStatus.PENDING_APPROVAL,
    drift: null,
  };
}

function resolveExposedName(
  originalName: string,
  toolPrefix: string,
  prefixMode: ToolPrefixMode,
  usedToolNames?: Set<string>,
): string {
  const sanitizedPrefix = toolPrefix.replace(/[^a-zA-Z0-9_-]/g, "_");
  if (prefixMode === ToolPrefixMode.ALWAYS) {
    return `${sanitizedPrefix}__${originalName}`;
  }
  if (usedToolNames && usedToolNames.has(originalName)) {
    return `${sanitizedPrefix}__${originalName}`;
  }
  return originalName;
}

function deriveRisk(
  tool: DiscoveredUpstreamTool,
  policy: UpstreamToolPolicy,
): McpToolRisk {
  if (
    tool.annotations?.destructiveHint === true ||
    policy.requiredScope === McpScope.EXEC ||
    policy.requiredScope === McpScope.ADMIN
  ) {
    return "high";
  }
  if (policy.requiredScope === McpScope.WRITE || !policy.readonlyAllowed) {
    return "medium";
  }
  return "low";
}

function tokenHasScope(token: VerifiedMcpToken, required: McpScope): boolean {
  return (
    token.scopes.includes(McpScope.ADMIN) || token.scopes.includes(required)
  );
}

function decryptAuthPayload(row: ProviderRow): DecryptedHttpAuthConfig {
  const payload = decryptProviderAuthPayload(row.encryptedAuthJson);
  return {
    authType: row.authType,
    authHeaderName: row.authHeaderName,
    authSecret: payload.authSecret,
    customHeaders: payload.customHeaders,
  };
}

function decryptEnvMap(row: ProviderRow): Record<string, string> {
  if (!row.encryptedEnvJson) return {};
  try {
    return JSON.parse(decryptSecret(row.encryptedEnvJson)) as Record<
      string,
      string
    >;
  } catch {
    return {};
  }
}

function buildHttpConfig(
  row: ProviderRow,
  oauthBearerToken?: string,
): UpstreamHttpConnectionConfig {
  if (!row.url) {
    throw new AppError(
      `Provider '${row.name}' is missing an upstream URL`,
      400,
      "INVALID_UPSTREAM_URL",
    );
  }
  const auth: DecryptedHttpAuthConfig =
    oauthBearerToken !== undefined
      ? {
          authType: UpstreamAuthType.BEARER,
          authHeaderName: null,
          authSecret: oauthBearerToken,
        }
      : decryptAuthPayload(row);

  return {
    providerId: row.id,
    url: row.url,
    transport:
      row.transport === UpstreamTransport.SSE
        ? UpstreamTransport.SSE
        : UpstreamTransport.STREAMABLE_HTTP,
    auth,
    allowPrivateNetwork: row.allowPrivateNetwork,
    timeoutMs: row.timeoutMs,
    idleTimeoutMs: row.idleTimeoutMs,
  };
}

function isUpstreamUnauthorizedError(err: unknown): boolean {
  if (err instanceof AppError) {
    return false;
  }
  if (err instanceof StreamableHTTPError) {
    return err.code === 401;
  }
  if (err instanceof SseError) {
    return err.code === 401;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return /\b401\b|unauthorized|invalid_token/i.test(msg);
}

async function withUpstreamOAuthRetry<T>(
  row: ProviderRow,
  run: (cfg: UpstreamHttpConnectionConfig) => Promise<T>,
  actor?: UserProfile,
): Promise<T> {
  if (!isOAuthUpstreamAuthType(row.authType)) {
    return run(buildHttpConfig(row));
  }

  const initialToken = await UpstreamOAuthService.getAccessToken(row.id);
  try {
    return await run(buildHttpConfig(row, initialToken));
  } catch (err: unknown) {
    if (!isUpstreamUnauthorizedError(err)) {
      throw err;
    }

    await upstreamHttpPool.evict(row.id);
    const refreshedToken = await UpstreamOAuthService.getAccessToken(row.id, {
      forceRefresh: true,
      failedAccessToken: initialToken,
    });
    await upstreamHttpPool.evict(row.id);

    try {
      return await run(buildHttpConfig(row, refreshedToken));
    } catch (retryErr: unknown) {
      if (isUpstreamUnauthorizedError(retryErr)) {
        UpstreamOAuthService.markAuthFailure(
          row.id,
          UpstreamOAuthStatus.EXPIRED,
          "Upstream MCP server rejected refreshed OAuth token (HTTP 401)",
          actor,
        );
      }
      throw retryErr;
    }
  }
}

function buildStdioConfig(row: ProviderRow): StdioConnectionConfig {
  if (!row.command) {
    throw new AppError(
      `Provider '${row.name}' is missing a stdio command`,
      400,
      "INVALID_STDIO_COMMAND",
    );
  }
  return {
    providerId: row.id,
    command: row.command,
    args: safeJsonParse<string[]>(row.argsJson, []),
    cwd: row.cwd,
    env: decryptEnvMap(row),
    timeoutMs: row.timeoutMs,
    idleTimeoutMs: row.idleTimeoutMs,
  };
}

function buildToolItems(
  row: ProviderRow,
  usedToolNames?: Set<string>,
): UpstreamProviderToolItem[] {
  const discovered = safeJsonParse<DiscoveredUpstreamTool[]>(
    row.cachedToolsJson,
    [],
  );
  const policies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
    row.toolPoliciesJson,
    {},
  );

  return discovered.map((tool) => {
    const policy =
      policies[tool.name] ?? defaultPolicyForTool(tool, row.autoEnableNewTools);
    const exposedName = resolveExposedName(
      tool.name,
      row.toolPrefix,
      row.prefixMode,
      usedToolNames,
    );
    const fingerprint = computeToolFingerprint(tool);
    const reviewStatus = resolveReviewStatus(policy);
    return {
      originalName: tool.name,
      exposedName,
      title: tool.title || tool.name,
      description: tool.description || "",
      parameters: jsonSchemaToToolParameters(tool.inputSchema),
      inputSchema: tool.inputSchema ?? { type: "object", properties: {} },
      annotations: tool.annotations,
      readOnlyHint: tool.annotations?.readOnlyHint === true,
      destructiveHint: tool.annotations?.destructiveHint === true,
      fingerprint,
      reviewStatus,
      drift: policy.drift ?? null,
      policy,
    };
  });
}

function toProviderRecord(row: ProviderRow): UpstreamProviderRecord {
  const tools = buildToolItems(row);
  const enabledTools = tools.filter((t) => t.policy.enabled);
  const readonlyTools = enabledTools.filter((t) => t.policy.readonlyAllowed);
  const pendingTools = tools.filter(
    (t) => t.reviewStatus === UpstreamToolReviewStatus.PENDING_APPROVAL,
  );
  const driftedTools = tools.filter(
    (t) => t.reviewStatus === UpstreamToolReviewStatus.DRIFTED,
  );

  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    kind: row.kind,
    transport: row.transport,
    enabled: row.enabled,
    url: row.url,
    authType: row.authType,
    authHeaderName: row.authHeaderName,
    hasSecretConfig: Boolean(row.encryptedAuthJson),
    oauth: toUpstreamOAuthSummary(row),
    allowPrivateNetwork: row.allowPrivateNetwork,
    timeoutMs: row.timeoutMs,
    command: row.command,
    args: safeJsonParse<string[]>(row.argsJson, []),
    cwd: row.cwd,
    envKeys: safeJsonParse<string[]>(row.envKeysJson, []),
    idleTimeoutMs: row.idleTimeoutMs,
    prefixMode: row.prefixMode,
    toolPrefix: row.toolPrefix,
    autoEnableNewTools: row.autoEnableNewTools,
    status: row.status,
    lastError: row.lastError,
    lastSyncedAt: row.lastSyncedAt,
    toolCount: tools.length,
    enabledToolCount: enabledTools.length,
    readonlyToolCount: readonlyTools.length,
    pendingToolCount: pendingTools.length,
    driftedToolCount: driftedTools.length,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toProviderDetail(row: ProviderRow): UpstreamProviderDetail {
  return {
    ...toProviderRecord(row),
    tools: buildToolItems(row),
    stderrTail:
      row.transport === UpstreamTransport.STDIO
        ? stdioProviderPool.getStderrTail(row.id)
        : [],
  };
}

function serializeUpstreamContent(
  content: Array<Record<string, unknown>>,
  structuredContent?: Record<string, unknown>,
): string {
  const textParts = content
    .map((item) => {
      if (item.type === "text" && typeof item.text === "string") {
        return item.text;
      }
      if (
        (item.type === "image" || item.type === "audio") &&
        typeof item.mimeType === "string"
      ) {
        return `[${item.type}: ${item.mimeType}]`;
      }
      return JSON.stringify(item);
    })
    .filter(Boolean);
  if (textParts.length === 0 && structuredContent !== undefined) {
    return JSON.stringify(structuredContent);
  }
  return textParts.join("\n");
}

class UpstreamMcpProvider implements McpProvider {
  readonly id: string;
  readonly name: string;
  readonly kind: McpProviderKind;

  constructor(private readonly row: ProviderRow) {
    this.id = row.slug;
    this.name = row.name;
    this.kind = row.kind;
  }

  getDescriptor(): McpModuleDescriptor {
    const tools = buildToolItems(this.row);
    const enabled = tools.filter((t) => t.policy.enabled);
    return {
      id: this.row.slug,
      name: this.row.name,
      description:
        this.row.description ||
        `Upstream ${this.row.transport} MCP server (${this.row.url ?? this.row.command ?? this.row.slug})`,
      version: "upstream",
      kind: this.row.kind,
      toolCount: enabled.length,
      promptCount: 0,
      readonlyToolCount: enabled.filter((t) => t.policy.readonlyAllowed).length,
    };
  }

  getToolDescriptors(): McpToolDescriptor[] {
    const discovered = safeJsonParse<DiscoveredUpstreamTool[]>(
      this.row.cachedToolsJson,
      [],
    );
    const policies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
      this.row.toolPoliciesJson,
      {},
    );

    return discovered
      .map((tool) => {
        const policy =
          policies[tool.name] ??
          defaultPolicyForTool(tool, this.row.autoEnableNewTools);
        if (!policy.enabled) return null;
        const exposedName = resolveExposedName(
          tool.name,
          this.row.toolPrefix,
          this.row.prefixMode,
        );
        return {
          name: exposedName,
          moduleId: this.row.slug,
          moduleName: this.row.name,
          title: tool.title || tool.name,
          description: tool.description || "",
          requiredScope: policy.requiredScope,
          readonlyAvailable: policy.readonlyAllowed,
          risk: deriveRisk(tool, policy),
          parameters: jsonSchemaToToolParameters(tool.inputSchema),
          exampleArgs: {},
        } satisfies McpToolDescriptor;
      })
      .filter((t): t is McpToolDescriptor => t !== null);
  }

  mount(
    server: McpServer,
    token: VerifiedMcpToken,
    options: McpMountOptions,
  ): McpMountResult {
    const { readonlyEndpoint, usedToolNames } = options;
    const endpointSlug =
      options.endpointSlug ?? (readonlyEndpoint ? "mcp-readonly" : "mcp");
    const discovered = safeJsonParse<DiscoveredUpstreamTool[]>(
      this.row.cachedToolsJson,
      [],
    );
    const policies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
      this.row.toolPoliciesJson,
      {},
    );

    let mountedTools = 0;

    for (const tool of discovered) {
      const policy =
        policies[tool.name] ??
        defaultPolicyForTool(tool, this.row.autoEnableNewTools);
      if (!policy.enabled) continue;
      if (readonlyEndpoint && !policy.readonlyAllowed) continue;

      const exposedName = resolveExposedName(
        tool.name,
        this.row.toolPrefix,
        this.row.prefixMode,
        usedToolNames,
      );

      if (!isToolAllowedByMountOptions(exposedName, options, tool.name)) {
        continue;
      }

      // Avoid double registration if same exposed name still collides
      if (usedToolNames?.has(exposedName)) {
        continue;
      }

      const zodInput = jsonSchemaToZodObject(tool.inputSchema);

      server.registerTool(
        exposedName,
        {
          title: tool.title || tool.name,
          description: tool.description || `Proxied tool from ${this.row.name}`,
          inputSchema: zodInput,
          annotations: tool.annotations,
        },
        async (rawArgs: Record<string, unknown>) => {
          const started = Date.now();
          try {
            if (!tokenHasScope(token, policy.requiredScope)) {
              throw new Error(
                `Insufficient scope: '${policy.requiredScope}' is required for ${exposedName}`,
              );
            }

            if (readonlyEndpoint && !policy.readonlyAllowed) {
              throw new Error(
                `Access denied: tool '${exposedName}' is not allowed on /mcp-readonly`,
              );
            }

            const result =
              this.row.transport === UpstreamTransport.STDIO
                ? await stdioProviderPool.callTool(
                    buildStdioConfig(this.row),
                    tool.name,
                    rawArgs,
                  )
                : await withUpstreamOAuthRetry(this.row, (cfg) =>
                    UpstreamHttpDriver.callTool(cfg, tool.name, rawArgs),
                  );

            const preview = serializeUpstreamContent(
              result.content,
              result.structuredContent,
            );
            AuditService.record({
              category: AuditCategory.TOOL_CALL,
              action: "tool.call",
              authType:
                token.auditAuthType ??
                (token.authType === McpAuthType.API_KEY
                  ? AuditAuthType.API_KEY
                  : AuditAuthType.OAUTH),
              userId: token.userId,
              userName: token.userName,
              clientId: token.clientId,
              clientName: token.clientName,
              tokenId: token.tokenId,
              serverId: this.row.id,
              serverName: this.row.name,
              endpointSlug,
              providerId: this.id,
              targetType: "tool",
              targetId: exposedName,
              toolName: exposedName,
              args: rawArgs,
              outputPreview: preview,
              status: result.isError ? AuditStatus.ERROR : AuditStatus.SUCCESS,
              errorMessage: result.isError ? preview.slice(0, 500) : null,
              durationMs: Date.now() - started,
            });

            return {
              content: result.content as never,
              ...(result.structuredContent !== undefined
                ? { structuredContent: result.structuredContent }
                : {}),
              ...(result.isError ? { isError: true } : {}),
            };
          } catch (err: unknown) {
            const message = err instanceof Error ? err.message : String(err);
            const isDenied =
              message.startsWith("Access denied") ||
              message.startsWith("Insufficient scope");

            AuditService.record({
              category: AuditCategory.TOOL_CALL,
              action: "tool.call",
              authType:
                token.auditAuthType ??
                (token.authType === McpAuthType.API_KEY
                  ? AuditAuthType.API_KEY
                  : AuditAuthType.OAUTH),
              userId: token.userId,
              userName: token.userName,
              clientId: token.clientId,
              clientName: token.clientName,
              tokenId: token.tokenId,
              serverId: this.row.id,
              serverName: this.row.name,
              endpointSlug,
              providerId: this.id,
              targetType: "tool",
              targetId: exposedName,
              toolName: exposedName,
              args: rawArgs,
              status: isDenied ? AuditStatus.DENIED : AuditStatus.ERROR,
              errorMessage: message,
              durationMs: Date.now() - started,
            });

            return {
              isError: true,
              content: [{ type: "text" as const, text: `Error: ${message}` }],
            };
          }
        },
      );

      usedToolNames?.add(exposedName);
      mountedTools += 1;
    }

    return { mountedTools, mountedPrompts: 0 };
  }
}

export class ProvidersService {
  static list(): UpstreamProviderRecord[] {
    const rows = db
      .select()
      .from(mcpProviders)
      .orderBy(desc(mcpProviders.createdAt))
      .all();
    return rows.map(toProviderRecord);
  }

  static getDetail(id: string): UpstreamProviderDetail {
    const row = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!row) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }
    return toProviderDetail(row);
  }

  static getDynamicProviders(): McpProvider[] {
    const rows = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.enabled, true))
      .orderBy(desc(mcpProviders.createdAt))
      .all();

    return rows
      .filter((row) => {
        if (
          row.transport === UpstreamTransport.STDIO &&
          !CONFIG.ENABLE_STDIO_PROVIDERS
        ) {
          return false;
        }
        return true;
      })
      .map((row) => new UpstreamMcpProvider(row));
  }

  static async create(
    input: CreateUpstreamProviderDto,
  ): Promise<UpstreamProviderDetail> {
    if (RESERVED_SLUGS.has(input.slug)) {
      throw new AppError(
        `Slug '${input.slug}' is reserved for a built-in module`,
        400,
        "RESERVED_SLUG",
      );
    }

    const existing = db
      .select({ id: mcpProviders.id })
      .from(mcpProviders)
      .where(eq(mcpProviders.slug, input.slug))
      .get();
    if (existing) {
      throw new AppError(
        `A provider with slug '${input.slug}' already exists`,
        409,
        "DUPLICATE_SLUG",
      );
    }

    const isStdio = input.transport === UpstreamTransport.STDIO;
    if (isStdio && !CONFIG.ENABLE_STDIO_PROVIDERS) {
      throw new ForbiddenError(
        "Local stdio MCP providers are disabled (set ENABLE_STDIO_PROVIDERS=true to enable)",
      );
    }

    const authType = isStdio
      ? UpstreamAuthType.NONE
      : (input.authType ?? UpstreamAuthType.NONE);
    const allowPrivateNetwork = isStdio
      ? false
      : Boolean(input.allowPrivateNetwork);

    if (!isStdio && input.url) {
      await assertSafeUpstreamUrl(input.url, allowPrivateNetwork);
    }
    if (!isStdio && isOAuthUpstreamAuthType(authType)) {
      await validateOAuthConfigUrls(input.oauth, allowPrivateNetwork);
    }

    let encryptedAuthJson: string | null = null;
    let oauthMetaJson: string | null = null;
    if (!isStdio && isOAuthUpstreamAuthType(authType)) {
      const merged = mergeOAuthMetaOnSave(
        authType,
        null,
        input.oauth,
        {},
        false,
      );
      oauthMetaJson = merged.metaJson;
      encryptedAuthJson = encryptProviderAuthPayload(merged.secrets);
    } else if (
      !isStdio &&
      (input.authSecret ||
        (input.customHeaders && Object.keys(input.customHeaders).length > 0))
    ) {
      const payload: EncryptedProviderAuthPayload = {};
      if (input.authSecret) payload.authSecret = input.authSecret;
      if (input.customHeaders) payload.customHeaders = input.customHeaders;
      encryptedAuthJson = encryptProviderAuthPayload(payload);
    }

    let encryptedEnvJson: string | null = null;
    const envKeys: string[] = [];
    if (isStdio && input.env && Object.keys(input.env).length > 0) {
      envKeys.push(...Object.keys(input.env));
      encryptedEnvJson = encryptSecret(JSON.stringify(input.env));
    }

    const id = randomId("prv");
    const now = Date.now();
    const kind = isStdio
      ? McpProviderKind.UPSTREAM_STDIO
      : McpProviderKind.UPSTREAM_HTTP;

    const created = db.transaction((tx) => {
      tx.insert(mcpProviders)
        .values({
          id,
          slug: input.slug,
          name: input.name,
          description: input.description ?? "",
          kind,
          transport: input.transport,
          enabled: input.enabled ?? true,
          url: isStdio ? null : (input.url ?? null),
          authType,
          authHeaderName: isStdio ? null : (input.authHeaderName ?? null),
          encryptedAuthJson,
          oauthMetaJson,
          allowPrivateNetwork,
          timeoutMs: input.timeoutMs ?? CONFIG.UPSTREAM_DEFAULT_TIMEOUT_MS,
          command: isStdio ? (input.command ?? null) : null,
          argsJson: JSON.stringify(isStdio ? (input.args ?? []) : []),
          cwd: isStdio ? (input.cwd ?? null) : null,
          encryptedEnvJson,
          envKeysJson: JSON.stringify(envKeys),
          idleTimeoutMs:
            input.idleTimeoutMs ??
            (isStdio
              ? CONFIG.STDIO_IDLE_TIMEOUT_MS
              : CONFIG.UPSTREAM_HTTP_IDLE_TIMEOUT_MS),
          prefixMode: input.prefixMode ?? ToolPrefixMode.AUTO,
          toolPrefix: input.toolPrefix || input.slug,
          autoEnableNewTools: input.autoEnableNewTools ?? true,
          cachedToolsJson: "[]",
          toolPoliciesJson: "{}",
          status: ProviderStatus.UNKNOWN,
          lastError: null,
          lastSyncedAt: null,
          createdAt: now,
          updatedAt: now,
        })
        .run();

      return tx
        .select()
        .from(mcpProviders)
        .where(eq(mcpProviders.id, id))
        .get()!;
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: created.id,
      slug: created.slug,
      action: "created",
    });

    return toProviderDetail(created);
  }

  static async update(
    id: string,
    input: UpdateUpstreamProviderDto,
  ): Promise<UpstreamProviderDetail> {
    const existing = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }

    const nextTransport = input.transport ?? existing.transport;
    const isStdio = nextTransport === UpstreamTransport.STDIO;
    if (isStdio && !CONFIG.ENABLE_STDIO_PROVIDERS) {
      throw new ForbiddenError(
        "Local stdio MCP providers are disabled (set ENABLE_STDIO_PROVIDERS=true to enable)",
      );
    }

    const nextAllowPrivate =
      input.allowPrivateNetwork ?? existing.allowPrivateNetwork;
    const nextUrl = isStdio ? null : (input.url ?? existing.url);
    const nextAuthType = isStdio
      ? UpstreamAuthType.NONE
      : (input.authType ?? existing.authType);
    if (!isStdio && nextUrl) {
      await assertSafeUpstreamUrl(nextUrl, nextAllowPrivate);
    }
    if (!isStdio && isOAuthUpstreamAuthType(nextAuthType)) {
      await validateOAuthConfigUrls(input.oauth, nextAllowPrivate);
    }

    let encryptedAuthJson = existing.encryptedAuthJson;
    let oauthMetaJson = existing.oauthMetaJson;
    let shouldClearOAuthStates =
      isStdio ||
      nextAuthType !== existing.authType ||
      nextAllowPrivate !== existing.allowPrivateNetwork ||
      Boolean(existing.url && nextUrl && existing.url !== nextUrl);
    const currentSecrets = decryptProviderAuthPayload(
      existing.encryptedAuthJson,
    );

    if (isStdio) {
      encryptedAuthJson = null;
      oauthMetaJson = null;
    } else if (isOAuthUpstreamAuthType(nextAuthType)) {
      const sameOAuthFlow = existing.authType === nextAuthType;
      const urlChanged = Boolean(
        existing.url && nextUrl && existing.url !== nextUrl,
      );
      const existingOAuthMeta = sameOAuthFlow
        ? parseStoredOAuthMeta(existing.oauthMetaJson)
        : null;
      const baseSecrets: EncryptedProviderAuthPayload = sameOAuthFlow
        ? currentSecrets
        : { oauthClientSecret: currentSecrets.oauthClientSecret };
      const merged = mergeOAuthMetaOnSave(
        nextAuthType,
        existingOAuthMeta,
        input.oauth,
        baseSecrets,
        Boolean(input.clearSecretConfig),
        urlChanged,
      );
      if (merged.tokensCleared) {
        shouldClearOAuthStates = true;
      }
      if (merged.metaJson) {
        const parsedMeta = parseStoredOAuthMeta(merged.metaJson);
        if (
          nextAuthType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS &&
          !parsedMeta.clientId
        ) {
          throw new AppError(
            "Client ID is required for OAuth 2.1 client credentials providers",
            400,
            "OAUTH_CLIENT_ID_REQUIRED",
          );
        }
        if (!nextAllowPrivate) {
          await validateOAuthConfigUrls(parsedMeta, nextAllowPrivate);
        }
      }
      oauthMetaJson = merged.metaJson;
      encryptedAuthJson = encryptProviderAuthPayload(merged.secrets);
    } else {
      oauthMetaJson = null;
      if (input.clearSecretConfig) {
        encryptedAuthJson = null;
      } else if (
        input.authSecret !== undefined ||
        input.customHeaders !== undefined ||
        isOAuthUpstreamAuthType(existing.authType)
      ) {
        const nextPayload: EncryptedProviderAuthPayload = {
          authSecret:
            input.authSecret !== undefined
              ? input.authSecret
              : currentSecrets.authSecret,
          customHeaders:
            input.customHeaders !== undefined
              ? input.customHeaders
              : currentSecrets.customHeaders,
        };
        encryptedAuthJson = encryptProviderAuthPayload(nextPayload);
      }
    }

    let encryptedEnvJson = existing.encryptedEnvJson;
    let envKeysJson = existing.envKeysJson;
    if (!isStdio || input.clearEnv) {
      encryptedEnvJson = null;
      envKeysJson = "[]";
    } else if (input.env !== undefined) {
      const keys = Object.keys(input.env);
      envKeysJson = JSON.stringify(keys);
      encryptedEnvJson =
        keys.length > 0 ? encryptSecret(JSON.stringify(input.env)) : null;
    }

    const now = Date.now();
    const updated = db.transaction((tx) => {
      if (shouldClearOAuthStates) {
        tx.delete(upstreamOAuthStates)
          .where(eq(upstreamOAuthStates.providerId, id))
          .run();
      }
      tx.update(mcpProviders)
        .set({
          name: input.name ?? existing.name,
          description: input.description ?? existing.description,
          kind: isStdio
            ? McpProviderKind.UPSTREAM_STDIO
            : McpProviderKind.UPSTREAM_HTTP,
          transport: nextTransport,
          enabled: input.enabled ?? existing.enabled,
          url: nextUrl,
          authType: nextAuthType,
          authHeaderName: isStdio
            ? null
            : input.authHeaderName !== undefined
              ? input.authHeaderName
              : existing.authHeaderName,
          encryptedAuthJson,
          oauthMetaJson,
          allowPrivateNetwork: isStdio ? false : nextAllowPrivate,
          timeoutMs: input.timeoutMs ?? existing.timeoutMs,
          command: isStdio ? (input.command ?? existing.command) : null,
          argsJson:
            isStdio && input.args !== undefined
              ? JSON.stringify(input.args)
              : isStdio
                ? existing.argsJson
                : "[]",
          cwd: isStdio
            ? input.cwd !== undefined
              ? input.cwd
              : existing.cwd
            : null,
          encryptedEnvJson,
          envKeysJson,
          idleTimeoutMs: input.idleTimeoutMs ?? existing.idleTimeoutMs,
          prefixMode: input.prefixMode ?? existing.prefixMode,
          toolPrefix: input.toolPrefix ?? existing.toolPrefix,
          autoEnableNewTools:
            input.autoEnableNewTools ?? existing.autoEnableNewTools,
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, id))
        .run();

      return tx
        .select()
        .from(mcpProviders)
        .where(eq(mcpProviders.id, id))
        .get()!;
    });

    await Promise.all([
      stdioProviderPool.evict(id),
      upstreamHttpPool.evict(id),
    ]);

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: updated.id,
      slug: updated.slug,
      action: "updated",
    });

    return toProviderDetail(updated);
  }

  static async remove(id: string): Promise<void> {
    const existing = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }

    await Promise.all([
      stdioProviderPool.evict(id),
      upstreamHttpPool.evict(id),
    ]);
    db.transaction((tx) => {
      tx.delete(upstreamOAuthStates)
        .where(eq(upstreamOAuthStates.providerId, id))
        .run();
      tx.delete(mcpProviders).where(eq(mcpProviders.id, id)).run();
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id,
      slug: existing.slug,
      action: "deleted",
    });
  }

  static async syncTools(
    id: string,
    actor?: UserProfile,
  ): Promise<SyncProviderResult> {
    const row = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!row) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }

    const started = Date.now();
    try {
      const discovered =
        row.transport === UpstreamTransport.STDIO
          ? await stdioProviderPool.discoverTools(buildStdioConfig(row))
          : await withUpstreamOAuthRetry(
              row,
              (cfg) => UpstreamHttpDriver.discoverTools(cfg),
              actor,
            );

      const previousTools = safeJsonParse<DiscoveredUpstreamTool[]>(
        row.cachedToolsJson,
        [],
      );
      const prevToolMap = new Map(previousTools.map((t) => [t.name, t]));
      const existingPolicies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
        row.toolPoliciesJson,
        {},
      );
      const now = Date.now();
      const mergedPolicies: Record<string, UpstreamToolPolicy> = {};
      const driftedTools: SyncProviderToolDriftSummary[] = [];
      const newlyDriftedForAudit: SyncProviderToolDriftSummary[] = [];
      let newToolCount = 0;

      for (const tool of discovered) {
        const currentFp = computeToolFingerprint(tool);
        const existingPolicy = existingPolicies[tool.name];
        const prevTool = prevToolMap.get(tool.name);

        if (!existingPolicy && !prevTool) {
          newToolCount += 1;
          const base = defaultPolicyForTool(tool, row.autoEnableNewTools);
          mergedPolicies[tool.name] = row.autoEnableNewTools
            ? {
                ...base,
                approvedFingerprint: currentFp,
                approvedAt: now,
                drift: null,
              }
            : {
                ...base,
                approvedFingerprint: undefined,
                approvedAt: undefined,
                drift: null,
              };
          continue;
        }

        const prevPolicy =
          existingPolicy ?? defaultPolicyForTool(tool, row.autoEnableNewTools);
        const prevStatus = resolveReviewStatus(prevPolicy);

        // Tools awaiting initial approval stay pending until an admin approves them
        if (
          prevStatus === UpstreamToolReviewStatus.PENDING_APPROVAL &&
          !prevPolicy.approvedFingerprint
        ) {
          mergedPolicies[tool.name] = {
            ...prevPolicy,
            reviewStatus: UpstreamToolReviewStatus.PENDING_APPROVAL,
            drift: null,
          };
          continue;
        }

        const baselineFp =
          prevPolicy.approvedFingerprint ??
          (prevTool ? computeToolFingerprint(prevTool) : currentFp);

        if (currentFp === baselineFp) {
          mergedPolicies[tool.name] = {
            ...prevPolicy,
            reviewStatus: UpstreamToolReviewStatus.APPROVED,
            approvedFingerprint: baselineFp,
            approvedAt: prevPolicy.approvedAt ?? now,
            drift: null,
          };
          continue;
        }

        // Tool definition drifted relative to the last approved fingerprint
        const isNewDrift =
          !prevPolicy.drift || prevPolicy.drift.currentFingerprint !== currentFp;

        const baselineSnapshot = prevPolicy.drift
          ? {
              title: prevPolicy.drift.previousTitle,
              description: prevPolicy.drift.previousDescription,
              inputSchema: prevPolicy.drift.previousInputSchema,
              annotations: prevPolicy.drift.previousAnnotations,
            }
          : {
              title: prevTool?.title,
              description: prevTool?.description,
              inputSchema: prevTool?.inputSchema,
              annotations: prevTool?.annotations,
            };

        const driftInfo: UpstreamToolDriftInfo = isNewDrift
          ? {
              previousFingerprint: baselineFp,
              currentFingerprint: currentFp,
              changedFields: detectToolDriftFields(baselineSnapshot, tool),
              detectedAt: now,
              previousTitle: baselineSnapshot.title,
              previousDescription: baselineSnapshot.description,
              previousAnnotations: baselineSnapshot.annotations,
              previousInputSchema: baselineSnapshot.inputSchema,
            }
          : prevPolicy.drift!;

        const shouldPause = !row.autoEnableNewTools;
        const summary: SyncProviderToolDriftSummary = {
          toolName: tool.name,
          changedFields: driftInfo.changedFields,
          paused: shouldPause,
        };
        driftedTools.push(summary);
        if (isNewDrift) {
          newlyDriftedForAudit.push(summary);
        }

        mergedPolicies[tool.name] = {
          ...prevPolicy,
          enabled: shouldPause ? false : prevPolicy.enabled,
          reviewStatus: UpstreamToolReviewStatus.DRIFTED,
          approvedFingerprint: baselineFp,
          drift: driftInfo,
        };
      }

      const discoveredNames = new Set(discovered.map((t) => t.name));
      const removedToolCount = previousTools.filter(
        (t) => !discoveredNames.has(t.name),
      ).length;

      const updated = db.transaction((tx) => {
        tx.update(mcpProviders)
          .set({
            cachedToolsJson: JSON.stringify(discovered),
            toolPoliciesJson: JSON.stringify(mergedPolicies),
            status: ProviderStatus.ONLINE,
            lastError: null,
            lastSyncedAt: now,
            updatedAt: now,
          })
          .where(eq(mcpProviders.id, id))
          .run();

        return tx
          .select()
          .from(mcpProviders)
          .where(eq(mcpProviders.id, id))
          .get()!;
      });

      if (newlyDriftedForAudit.length > 0) {
        AuditService.recordAdminMutation({
          actor,
          action: "provider.tool_drift",
          targetType: "provider",
          targetId: updated.id,
          providerId: updated.slug,
          details: {
            driftedCount: newlyDriftedForAudit.length,
            pausedCount: newlyDriftedForAudit.filter((d) => d.paused).length,
            autoEnableNewTools: updated.autoEnableNewTools,
            driftedTools: newlyDriftedForAudit,
          },
        });
      }

      sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
        id: updated.id,
        slug: updated.slug,
        status: updated.status,
        action: "synced",
        newToolCount,
        driftedCount: driftedTools.length,
      });

      return {
        ok: true,
        provider: toProviderDetail(updated),
        discoveredCount: discovered.length,
        newToolCount,
        driftedTools,
        removedToolCount,
        latencyMs: Date.now() - started,
      };
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      const now = Date.now();
      const updated = db.transaction((tx) => {
        tx.update(mcpProviders)
          .set({
            status: ProviderStatus.ERROR,
            lastError: message,
            updatedAt: now,
          })
          .where(eq(mcpProviders.id, id))
          .run();

        return tx
          .select()
          .from(mcpProviders)
          .where(eq(mcpProviders.id, id))
          .get()!;
      });

      sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
        id: updated.id,
        slug: updated.slug,
        status: updated.status,
        action: "sync_failed",
      });

      return {
        ok: false,
        provider: toProviderDetail(updated),
        discoveredCount: 0,
        newToolCount: 0,
        driftedTools: [],
        removedToolCount: 0,
        latencyMs: Date.now() - started,
        error: message,
      };
    }
  }

  static updateToolPolicies(
    id: string,
    input: UpdateProviderToolPoliciesDto,
  ): UpstreamProviderDetail {
    const existing = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }

    const discovered = safeJsonParse<DiscoveredUpstreamTool[]>(
      existing.cachedToolsJson,
      [],
    );
    const toolMap = new Map(discovered.map((t) => [t.name, t]));
    const currentPolicies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
      existing.toolPoliciesJson,
      {},
    );
    const now = Date.now();
    const nextPolicies: Record<string, UpstreamToolPolicy> = {
      ...currentPolicies,
    };

    for (const [toolName, nextPatch] of Object.entries(input.policies)) {
      const prev = currentPolicies[toolName];
      const tool = toolMap.get(toolName);
      const prevStatus = prev
        ? resolveReviewStatus(prev)
        : UpstreamToolReviewStatus.APPROVED;

      // Manually enabling a pending tool approves its current definition;
      // drifted tools remain flagged until explicitly approved via approveTools().
      if (
        prevStatus === UpstreamToolReviewStatus.PENDING_APPROVAL &&
        nextPatch.enabled &&
        tool
      ) {
        nextPolicies[toolName] = {
          ...(prev ?? {}),
          enabled: nextPatch.enabled,
          requiredScope: nextPatch.requiredScope,
          readonlyAllowed: nextPatch.readonlyAllowed,
          reviewStatus: UpstreamToolReviewStatus.APPROVED,
          approvedFingerprint: computeToolFingerprint(tool),
          approvedAt: now,
          drift: null,
        };
      } else {
        nextPolicies[toolName] = {
          ...(prev ?? {}),
          enabled: nextPatch.enabled,
          requiredScope: nextPatch.requiredScope,
          readonlyAllowed: nextPatch.readonlyAllowed,
        };
      }
    }

    const updated = db.transaction((tx) => {
      tx.update(mcpProviders)
        .set({
          toolPoliciesJson: JSON.stringify(nextPolicies),
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, id))
        .run();

      return tx
        .select()
        .from(mcpProviders)
        .where(eq(mcpProviders.id, id))
        .get()!;
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: updated.id,
      slug: updated.slug,
      action: "policies_updated",
    });

    return toProviderDetail(updated);
  }

  static approveTools(
    id: string,
    input: ApproveProviderToolsDto,
  ): { provider: UpstreamProviderDetail; approvedTools: string[] } {
    const existing = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }

    const discovered = safeJsonParse<DiscoveredUpstreamTool[]>(
      existing.cachedToolsJson,
      [],
    );
    const currentPolicies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
      existing.toolPoliciesJson,
      {},
    );
    const requestedSet = new Set(input.toolNames ?? []);
    const shouldEnable = input.enable !== false;
    const now = Date.now();
    const nextPolicies: Record<string, UpstreamToolPolicy> = {
      ...currentPolicies,
    };
    const approvedTools: string[] = [];

    for (const tool of discovered) {
      const prev =
        currentPolicies[tool.name] ??
        defaultPolicyForTool(tool, existing.autoEnableNewTools);
      const status = resolveReviewStatus(prev);
      const isTarget =
        requestedSet.has(tool.name) ||
        (Boolean(input.approveAll) &&
          status !== UpstreamToolReviewStatus.APPROVED);

      if (!isTarget) continue;

      nextPolicies[tool.name] = {
        ...prev,
        enabled: shouldEnable ? true : prev.enabled,
        reviewStatus: UpstreamToolReviewStatus.APPROVED,
        approvedFingerprint: computeToolFingerprint(tool),
        approvedAt: now,
        drift: null,
      };
      approvedTools.push(tool.name);
    }

    const updated = db.transaction((tx) => {
      tx.update(mcpProviders)
        .set({
          toolPoliciesJson: JSON.stringify(nextPolicies),
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, id))
        .run();

      return tx
        .select()
        .from(mcpProviders)
        .where(eq(mcpProviders.id, id))
        .get()!;
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: updated.id,
      slug: updated.slug,
      action: "tools_approved",
      approvedCount: approvedTools.length,
    });

    return {
      provider: toProviderDetail(updated),
      approvedTools,
    };
  }

  static async evictPool(id: string): Promise<EvictProviderPoolResult> {
    const existing = db
      .select({ id: mcpProviders.id, slug: mcpProviders.slug })
      .from(mcpProviders)
      .where(eq(mcpProviders.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Upstream provider '${id}' not found`);
    }

    const hadSession =
      upstreamHttpPool.hasSession(id) || stdioProviderPool.hasSession(id);

    await Promise.all([
      upstreamHttpPool.evict(id),
      stdioProviderPool.evict(id),
    ]);

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: existing.id,
      slug: existing.slug,
      action: "pool_evicted",
    });

    return {
      ok: true,
      providerId: existing.id,
      providerSlug: existing.slug,
      evicted: hadSession,
    };
  }
}
