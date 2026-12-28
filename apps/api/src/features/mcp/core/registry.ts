import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  AuditAuthType,
  AuditCategory,
  AuditStatus,
  EndpointToolFilterMode,
  McpAuthType,
  McpProviderKind,
  McpScope,
  type McpModuleDescriptor,
  type McpToolDescriptor,
} from "@repo/contracts";
import { AuditService } from "../../audit/service/audit.service.js";
import type { VerifiedMcpToken } from "../../oauth/service/oauth.service.js";
import {
  buildModuleDescriptor,
  buildModuleToolDescriptors,
} from "./define-module.js";
import type {
  McpModuleDefinition,
  McpMountOptions,
  McpMountResult,
  McpProvider,
  McpToolAnnotations,
  McpToolContext,
  McpToolDefinition,
} from "./types.js";

function resolveToolAnnotations(
  tool: McpToolDefinition,
  readonlyEndpoint: boolean,
): McpToolAnnotations {
  const isReadOnly =
    readonlyEndpoint || (tool.readonlyAvailable && tool.risk === "low");
  const defaults: McpToolAnnotations = {
    readOnlyHint: isReadOnly,
    destructiveHint: isReadOnly ? false : tool.risk === "high",
    idempotentHint: isReadOnly,
    openWorldHint: false,
  };

  if (!tool.annotations) {
    return defaults;
  }

  const overrides =
    typeof tool.annotations === "function"
      ? tool.annotations({ readonlyEndpoint })
      : tool.annotations;

  return {
    ...defaults,
    ...overrides,
  };
}

function tokenHasScope(token: VerifiedMcpToken, required: McpScope): boolean {
  return (
    token.scopes.includes(McpScope.ADMIN) || token.scopes.includes(required)
  );
}

export function isToolAllowedByMountOptions(
  toolName: string,
  options: McpMountOptions,
  originalName?: string,
): boolean {
  const mode = options.toolFilterMode ?? EndpointToolFilterMode.ALL;
  if (mode === EndpointToolFilterMode.ALL) return true;
  const set = new Set(options.toolList ?? []);
  const matched =
    set.has(toolName) || (originalName ? set.has(originalName) : false);
  return mode === EndpointToolFilterMode.ALLOWLIST ? matched : !matched;
}

class BuiltInModuleProvider implements McpProvider {
  readonly id: string;
  readonly name: string;
  readonly kind: McpProviderKind;

  constructor(private readonly mod: McpModuleDefinition) {
    this.id = mod.id;
    this.name = mod.name;
    this.kind = mod.kind ?? McpProviderKind.BUILTIN;
  }

  getDescriptor(): McpModuleDescriptor {
    return buildModuleDescriptor(this.mod);
  }

  getToolDescriptors(): McpToolDescriptor[] {
    return buildModuleToolDescriptors(this.mod);
  }

  mount(
    server: McpServer,
    token: VerifiedMcpToken,
    options: McpMountOptions,
  ): McpMountResult {
    const { readonlyEndpoint } = options;
    let mountedTools = 0;
    let mountedPrompts = 0;
    const ctx: McpToolContext = {
      token,
      readonlyEndpoint,
      moduleId: this.id,
      hasScope: (scope: McpScope) => tokenHasScope(token, scope),
    };

    const endpointSlug =
      options.endpointSlug ?? (readonlyEndpoint ? "mcp-readonly" : "mcp");

    for (const tool of this.mod.tools) {
      if (readonlyEndpoint && !tool.readonlyAvailable) {
        continue;
      }
      if (!isToolAllowedByMountOptions(tool.name, options)) {
        continue;
      }

      const inputSchema =
        typeof tool.inputSchema === "function"
          ? tool.inputSchema({ readonlyEndpoint })
          : tool.inputSchema;

      const description =
        typeof tool.description === "function"
          ? tool.description({ readonlyEndpoint })
          : tool.description;

      const annotations = resolveToolAnnotations(tool, readonlyEndpoint);

      server.registerTool(
        tool.name,
        {
          title: tool.title,
          description,
          inputSchema,
          annotations,
        },
        async (rawArgs: Record<string, unknown>) => {
          const started = Date.now();
          const auditMeta = tool.auditMeta
            ? tool.auditMeta(rawArgs as never)
            : {
                serverId:
                  typeof rawArgs.server_id === "string"
                    ? rawArgs.server_id
                    : null,
                args: rawArgs,
              };

          const targetServerId = auditMeta.serverId ?? null;
          const loggedArgs = auditMeta.args ?? rawArgs;
          let resolvedServerName: string | null = null;

          try {
            const requiredScope =
              typeof tool.requiredScope === "function"
                ? tool.requiredScope(rawArgs as never, ctx)
                : tool.requiredScope;

            if (!ctx.hasScope(requiredScope)) {
              throw new Error(
                `Insufficient scope: '${requiredScope}' is required for ${tool.name}`,
              );
            }

            if (targetServerId && this.mod.authorizeTarget) {
              const target = this.mod.authorizeTarget(targetServerId, ctx);
              resolvedServerName = target.name;
            }

            const result = await tool.handler(rawArgs as never, ctx);
            const serialized =
              typeof result === "string"
                ? result
                : JSON.stringify(result, null, 2);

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
              serverId: targetServerId,
              serverName: resolvedServerName,
              endpointSlug,
              providerId: this.id,
              targetType: "tool",
              targetId: tool.name,
              toolName: tool.name,
              args: loggedArgs,
              outputPreview: serialized,
              status: AuditStatus.SUCCESS,
              durationMs: Date.now() - started,
            });

            return { content: [{ type: "text" as const, text: serialized }] };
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
              serverId: targetServerId,
              serverName: resolvedServerName,
              endpointSlug,
              providerId: this.id,
              targetType: "tool",
              targetId: tool.name,
              toolName: tool.name,
              args: loggedArgs,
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
      options.usedToolNames?.add(tool.name);
      mountedTools += 1;
    }

    for (const prompt of this.mod.prompts ?? []) {
      server.registerPrompt(
        prompt.name,
        {
          title: prompt.title,
          description: prompt.description,
          argsSchema: prompt.argsSchema,
        },
        (args: Record<string, unknown>) => ({
          messages: [
            {
              role: "user" as const,
              content: {
                type: "text" as const,
                text: prompt.render(args as never),
              },
            },
          ],
        }),
      );
      mountedPrompts += 1;
    }

    return { mountedTools, mountedPrompts };
  }
}

export class McpProviderRegistry {
  private readonly providers = new Map<string, McpProvider>();
  private readonly dynamicSources: Array<() => McpProvider[]> = [];

  registerModule(mod: McpModuleDefinition): this {
    return this.registerProvider(new BuiltInModuleProvider(mod));
  }

  registerProvider(provider: McpProvider): this {
    if (this.providers.has(provider.id)) {
      throw new Error(`MCP provider '${provider.id}' is already registered`);
    }
    this.providers.set(provider.id, provider);
    return this;
  }

  registerDynamicSource(loader: () => McpProvider[]): this {
    this.dynamicSources.push(loader);
    return this;
  }

  private getAllProviders(): McpProvider[] {
    const all: McpProvider[] = Array.from(this.providers.values());
    const seen = new Set(all.map((p) => p.id));
    for (const source of this.dynamicSources) {
      for (const provider of source()) {
        if (seen.has(provider.id)) continue;
        seen.add(provider.id);
        all.push(provider);
      }
    }
    return all;
  }

  listBuiltinModules(): McpModuleDescriptor[] {
    return Array.from(this.providers.values()).map((p) => p.getDescriptor());
  }

  getBuiltinToolCatalog(): McpToolDescriptor[] {
    const tools: McpToolDescriptor[] = [];
    for (const provider of this.providers.values()) {
      tools.push(...provider.getToolDescriptors());
    }
    return tools;
  }

  listModules(): McpModuleDescriptor[] {
    return this.getAllProviders().map((p) => p.getDescriptor());
  }

  getToolCatalog(moduleIds?: string[]): McpToolDescriptor[] {
    const allowed =
      moduleIds && moduleIds.length > 0 ? new Set(moduleIds) : null;
    const tools: McpToolDescriptor[] = [];
    for (const provider of this.getAllProviders()) {
      if (allowed && !allowed.has(provider.id)) continue;
      tools.push(...provider.getToolDescriptors());
    }
    return tools;
  }

  mountIntoServer(
    server: McpServer,
    token: VerifiedMcpToken,
    options: McpMountOptions,
  ): McpMountResult {
    const endpointModules =
      options.allowedModules && options.allowedModules.length > 0
        ? options.allowedModules
        : null;
    const tokenModules =
      token.allowedModules && token.allowedModules.length > 0
        ? token.allowedModules
        : null;

    let allowedSet: Set<string> | null = null;
    if (endpointModules && tokenModules) {
      const tokenSet = new Set(tokenModules);
      allowedSet = new Set(endpointModules.filter((id) => tokenSet.has(id)));
    } else if (endpointModules) {
      allowedSet = new Set(endpointModules);
    } else if (tokenModules) {
      allowedSet = new Set(tokenModules);
    }

    const usedToolNames = options.usedToolNames ?? new Set<string>();
    const mountOpts: McpMountOptions = {
      ...options,
      usedToolNames,
    };

    let mountedTools = 0;
    let mountedPrompts = 0;
    for (const provider of this.getAllProviders()) {
      if (allowedSet && !allowedSet.has(provider.id)) {
        continue;
      }
      const res = provider.mount(server, token, mountOpts);
      mountedTools += res.mountedTools;
      mountedPrompts += res.mountedPrompts;
    }

    return { mountedTools, mountedPrompts };
  }
}
