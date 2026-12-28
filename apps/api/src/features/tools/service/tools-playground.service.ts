import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpError } from "@modelcontextprotocol/sdk/types.js";
import {
  AuditAuthType,
  McpAuthType,
  McpScope,
  UserRole,
  type TestToolContentBlock,
  type TestToolResult,
  type UserProfile,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { ForbiddenError, NotFoundError } from "../../../common/errors/index.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import type { VerifiedMcpToken } from "../../oauth/service/oauth.service.js";
import { ProvidersService } from "../../providers/service/providers.service.js";
import { ServersService } from "../../servers/service/servers.service.js";
import type { TestToolDto } from "../dto/tools.dto.js";

function resolvePrefixToken(moduleId: string): string | null {
  const provider = ProvidersService.list().find((p) => p.slug === moduleId);
  if (!provider) return null;
  const sanitizedPrefix = provider.toolPrefix.replace(/[^a-zA-Z0-9_-]/g, "_");
  return `${sanitizedPrefix}__`;
}

function resolveMountedToolName(
  requestedName: string,
  mountedNames: Set<string>,
  prefixToken: string | null,
): string | null {
  if (mountedNames.has(requestedName)) {
    return requestedName;
  }
  if (!prefixToken) {
    return null;
  }
  if (requestedName.startsWith(prefixToken)) {
    const stripped = requestedName.slice(prefixToken.length);
    if (mountedNames.has(stripped)) {
      return stripped;
    }
  } else {
    const prefixed = `${prefixToken}${requestedName}`;
    if (mountedNames.has(prefixed)) {
      return prefixed;
    }
  }
  return null;
}

function scopesForPlaygroundUser(
  role: UserRole,
  readonly: boolean,
): McpScope[] {
  if (readonly) {
    return [McpScope.READ];
  }
  if (role === UserRole.ADMIN) {
    return [McpScope.READ, McpScope.WRITE, McpScope.EXEC, McpScope.ADMIN];
  }
  return [McpScope.READ, McpScope.WRITE, McpScope.EXEC];
}

export class ToolsPlaygroundService {
  static async execute(
    actor: UserProfile,
    input: TestToolDto,
  ): Promise<TestToolResult> {
    const modules = McpService.listModules();
    const targetModule = modules.find((m) => m.id === input.moduleId);
    if (!targetModule) {
      throw new NotFoundError(`MCP module '${input.moduleId}' not found`);
    }

    const enabledServerIds = ServersService.list()
      .filter((s) => s.enabled)
      .map((s) => s.id);

    const token: VerifiedMcpToken = {
      authType: McpAuthType.OAUTH,
      auditAuthType: AuditAuthType.SESSION,
      tokenId: `playground:${actor.id}`,
      clientId: "dashboard",
      clientName: "Web Dashboard",
      userId: actor.id,
      userName: actor.name,
      userEmail: actor.email,
      scopes: scopesForPlaygroundUser(actor.role, input.readonly),
      allowedServerIds: enabledServerIds,
      allowedModules: [input.moduleId],
      resource: null,
      expiresAt: Date.now() + 60_000,
    };

    const server = McpService.createScopedServer(
      token,
      input.readonly,
      [input.moduleId],
      {
        endpointSlug: input.readonly ? "playground-readonly" : "playground",
      },
    );

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client(
      { name: "privatemcp-dashboard-playground", version: CONFIG.APP_VERSION },
      { capabilities: {} },
    );

    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    try {
      const listed = await client.listTools();
      const mountedNames = new Set((listed.tools ?? []).map((t) => t.name));
      const prefixToken = resolvePrefixToken(input.moduleId);
      const resolvedToolName = resolveMountedToolName(
        input.toolName,
        mountedNames,
        prefixToken,
      );

      if (!resolvedToolName) {
        if (input.readonly) {
          const fullCatalog = McpService.getToolCatalog([input.moduleId]);
          const fullMatch = fullCatalog.find(
            (t) =>
              t.name === input.toolName ||
              (prefixToken !== null &&
                (input.toolName === `${prefixToken}${t.name}` ||
                  t.name === `${prefixToken}${input.toolName}`)),
          );
          if (fullMatch && !fullMatch.readonlyAvailable) {
            throw new ForbiddenError(
              `Tool '${input.toolName}' is not permitted in read-only mode`,
            );
          }
        }
        throw new NotFoundError(
          `Tool '${input.toolName}' is not available on module '${input.moduleId}' (it may be disabled or not synced)`,
        );
      }

      const started = Date.now();
      try {
        const res = await client.callTool({
          name: resolvedToolName,
          arguments: input.arguments,
        });
        const durationMs = Date.now() - started;

        const structuredContent =
          res.structuredContent &&
          typeof res.structuredContent === "object" &&
          !Array.isArray(res.structuredContent)
            ? (res.structuredContent as Record<string, unknown>)
            : undefined;

        const content: TestToolContentBlock[] = Array.isArray(res.content)
          ? (res.content as TestToolContentBlock[])
          : [
              {
                type: "text",
                text: JSON.stringify(
                  structuredContent ?? res.toolResult ?? res,
                  null,
                  2,
                ),
              },
            ];

        const isError = Boolean(res.isError);
        return {
          ok: !isError,
          moduleId: input.moduleId,
          toolName: resolvedToolName,
          readonly: input.readonly,
          isError,
          durationMs,
          content,
          ...(structuredContent !== undefined ? { structuredContent } : {}),
        };
      } catch (err: unknown) {
        if (err instanceof McpError) {
          return {
            ok: false,
            moduleId: input.moduleId,
            toolName: resolvedToolName,
            readonly: input.readonly,
            isError: true,
            durationMs: Date.now() - started,
            content: [{ type: "text", text: err.message }],
          };
        }
        throw err;
      }
    } finally {
      await client.close().catch(() => {});
      await server.close().catch(() => {});
    }
  }
}
