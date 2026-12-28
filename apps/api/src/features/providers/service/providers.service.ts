import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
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
  ToolPrefixMode,
  UpstreamAuthType,
  UpstreamTransport,
  type DiscoveredUpstreamTool,
  type McpModuleDescriptor,
  type McpToolDescriptor,
  type McpToolRisk,
  type SyncProviderResult,
  type UpstreamProviderDetail,
  type UpstreamProviderRecord,
  type UpstreamProviderToolItem,
  type UpstreamToolPolicy,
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
import { mcpProviders } from "../schema/providers.schema.js";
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
  CreateUpstreamProviderDto,
  UpdateProviderToolPoliciesDto,
  UpdateUpstreamProviderDto,
} from "../dto/providers.dto.js";

const RESERVED_SLUGS = new Set(["server-ops", "builtin", "new"]);

type ProviderRow = typeof mcpProviders.$inferSelect;

interface EncryptedAuthPayload {
  authSecret?: string;
  customHeaders?: Record<string, string>;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function defaultPolicyForTool(tool: DiscoveredUpstreamTool): UpstreamToolPolicy {
  const isReadOnly = tool.annotations?.readOnlyHint === true;
  return {
    enabled: true,
    requiredScope: isReadOnly ? McpScope.READ : McpScope.WRITE,
    readonlyAllowed: isReadOnly,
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
  let payload: EncryptedAuthPayload = {};
  if (row.encryptedAuthJson) {
    try {
      payload = JSON.parse(decryptSecret(row.encryptedAuthJson)) as EncryptedAuthPayload;
    } catch {
      payload = {};
    }
  }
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

function buildHttpConfig(row: ProviderRow): UpstreamHttpConnectionConfig {
  if (!row.url) {
    throw new AppError(
      `Provider '${row.name}' is missing an upstream URL`,
      400,
      "INVALID_UPSTREAM_URL",
    );
  }
  return {
    providerId: row.id,
    url: row.url,
    transport:
      row.transport === UpstreamTransport.SSE
        ? UpstreamTransport.SSE
        : UpstreamTransport.STREAMABLE_HTTP,
    auth: decryptAuthPayload(row),
    allowPrivateNetwork: row.allowPrivateNetwork,
    timeoutMs: row.timeoutMs,
    idleTimeoutMs: row.idleTimeoutMs,
  };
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
    const policy = policies[tool.name] ?? defaultPolicyForTool(tool);
    const exposedName = resolveExposedName(
      tool.name,
      row.toolPrefix,
      row.prefixMode,
      usedToolNames,
    );
    return {
      originalName: tool.name,
      exposedName,
      title: tool.title || tool.name,
      description: tool.description || "",
      parameters: jsonSchemaToToolParameters(tool.inputSchema),
      readOnlyHint: tool.annotations?.readOnlyHint === true,
      destructiveHint: tool.annotations?.destructiveHint === true,
      policy,
    };
  });
}

function toProviderRecord(row: ProviderRow): UpstreamProviderRecord {
  const tools = buildToolItems(row);
  const enabledTools = tools.filter((t) => t.policy.enabled);
  const readonlyTools = enabledTools.filter((t) => t.policy.readonlyAllowed);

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
    allowPrivateNetwork: row.allowPrivateNetwork,
    timeoutMs: row.timeoutMs,
    command: row.command,
    args: safeJsonParse<string[]>(row.argsJson, []),
    cwd: row.cwd,
    envKeys: safeJsonParse<string[]>(row.envKeysJson, []),
    idleTimeoutMs: row.idleTimeoutMs,
    prefixMode: row.prefixMode,
    toolPrefix: row.toolPrefix,
    status: row.status,
    lastError: row.lastError,
    lastSyncedAt: row.lastSyncedAt,
    toolCount: tools.length,
    enabledToolCount: enabledTools.length,
    readonlyToolCount: readonlyTools.length,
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
        const policy = policies[tool.name] ?? defaultPolicyForTool(tool);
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
      const policy = policies[tool.name] ?? defaultPolicyForTool(tool);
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
                : await UpstreamHttpDriver.callTool(
                    buildHttpConfig(this.row),
                    tool.name,
                    rawArgs,
                  );

            const preview = serializeUpstreamContent(
              result.content,
              result.structuredContent,
            );
            AuditService.record({
              category: AuditCategory.TOOL_CALL,
              action: "tool.call",
              authType:
                token.authType === McpAuthType.API_KEY
                  ? AuditAuthType.API_KEY
                  : AuditAuthType.OAUTH,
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
                token.authType === McpAuthType.API_KEY
                  ? AuditAuthType.API_KEY
                  : AuditAuthType.OAUTH,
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

    if (!isStdio && input.url) {
      await assertSafeUpstreamUrl(input.url, Boolean(input.allowPrivateNetwork));
    }

    let encryptedAuthJson: string | null = null;
    if (
      !isStdio &&
      (input.authSecret ||
        (input.customHeaders && Object.keys(input.customHeaders).length > 0))
    ) {
      const payload: EncryptedAuthPayload = {};
      if (input.authSecret) payload.authSecret = input.authSecret;
      if (input.customHeaders) payload.customHeaders = input.customHeaders;
      encryptedAuthJson = encryptSecret(JSON.stringify(payload));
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
          authType: isStdio
            ? UpstreamAuthType.NONE
            : (input.authType ?? UpstreamAuthType.NONE),
          authHeaderName: isStdio ? null : (input.authHeaderName ?? null),
          encryptedAuthJson,
          allowPrivateNetwork: isStdio
            ? false
            : Boolean(input.allowPrivateNetwork),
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
    if (!isStdio && nextUrl) {
      await assertSafeUpstreamUrl(nextUrl, nextAllowPrivate);
    }

    let encryptedAuthJson = existing.encryptedAuthJson;
    if (isStdio || input.clearSecretConfig) {
      encryptedAuthJson = null;
    } else if (
      input.authSecret !== undefined ||
      input.customHeaders !== undefined
    ) {
      const current = decryptAuthPayload(existing);
      const nextPayload: EncryptedAuthPayload = {
        authSecret:
          input.authSecret !== undefined ? input.authSecret : current.authSecret,
        customHeaders:
          input.customHeaders !== undefined
            ? input.customHeaders
            : current.customHeaders,
      };
      encryptedAuthJson = encryptSecret(JSON.stringify(nextPayload));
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
          authType: isStdio
            ? UpstreamAuthType.NONE
            : (input.authType ?? existing.authType),
          authHeaderName: isStdio
            ? null
            : input.authHeaderName !== undefined
              ? input.authHeaderName
              : existing.authHeaderName,
          encryptedAuthJson,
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
    db.delete(mcpProviders).where(eq(mcpProviders.id, id)).run();

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id,
      slug: existing.slug,
      action: "deleted",
    });
  }

  static async syncTools(id: string): Promise<SyncProviderResult> {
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
          : await UpstreamHttpDriver.discoverTools(buildHttpConfig(row));

      const existingPolicies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
        row.toolPoliciesJson,
        {},
      );
      const mergedPolicies: Record<string, UpstreamToolPolicy> = {};
      for (const tool of discovered) {
        mergedPolicies[tool.name] =
          existingPolicies[tool.name] ?? defaultPolicyForTool(tool);
      }

      const now = Date.now();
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

      sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
        id: updated.id,
        slug: updated.slug,
        status: updated.status,
        action: "synced",
      });

      return {
        ok: true,
        provider: toProviderDetail(updated),
        discoveredCount: discovered.length,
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

    const currentPolicies = safeJsonParse<Record<string, UpstreamToolPolicy>>(
      existing.toolPoliciesJson,
      {},
    );
    const nextPolicies: Record<string, UpstreamToolPolicy> = {
      ...currentPolicies,
      ...input.policies,
    };

    const now = Date.now();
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
}
