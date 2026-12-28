import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { McpModuleDescriptor, McpToolDescriptor } from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import type { VerifiedMcpToken } from "../../oauth/service/oauth.service.js";
import type { McpMountOptions } from "../core/types.js";
import { McpProviderRegistry } from "../core/registry.js";
import { serverOpsModule } from "../modules/server-ops/index.js";
import { ProvidersService } from "../../providers/service/providers.service.js";

export {
  parseSystemdListOutput,
  type ParsedSystemdUnit,
} from "../modules/server-ops/helpers.js";
export {
  defineMcpModule,
  definePrompt,
  defineTool,
} from "../core/define-module.js";
export { McpProviderRegistry } from "../core/registry.js";
export type {
  McpModuleDefinition,
  McpMountOptions,
  McpPromptDefinition,
  McpProvider,
  McpToolContext,
  McpToolDefinition,
} from "../core/types.js";

export const mcpRegistry = new McpProviderRegistry()
  .registerModule(serverOpsModule)
  .registerDynamicSource(() => ProvidersService.getDynamicProviders());

export const MCP_TOOLS_CATALOG: McpToolDescriptor[] =
  mcpRegistry.getBuiltinToolCatalog();

export class McpService {
  static listBuiltinModules(): McpModuleDescriptor[] {
    return mcpRegistry.listBuiltinModules();
  }

  static listModules(): McpModuleDescriptor[] {
    return mcpRegistry.listModules();
  }

  static getToolCatalog(moduleIds?: string[]): McpToolDescriptor[] {
    return mcpRegistry.getToolCatalog(moduleIds);
  }

  static createScopedServer(
    token: VerifiedMcpToken,
    readonlyEndpoint: boolean,
    allowedModules?: string[],
    mountOverrides?: Partial<McpMountOptions>,
  ): McpServer {
    const endpointSlug =
      mountOverrides?.endpointSlug ??
      (readonlyEndpoint ? "mcp-readonly" : "mcp");
    const serverName =
      endpointSlug === "mcp"
        ? "privatemcp"
        : endpointSlug === "mcp-readonly"
          ? "privatemcp-readonly"
          : `privatemcp-${endpointSlug}`;

    const server = new McpServer({
      name: serverName,
      version: CONFIG.APP_VERSION,
    });

    const { mountedTools } = mcpRegistry.mountIntoServer(server, token, {
      readonlyEndpoint,
      allowedModules,
      ...mountOverrides,
      endpointSlug,
    });

    if (mountedTools === 0) {
      server.server.registerCapabilities({ tools: {} });
      server.server.setRequestHandler(ListToolsRequestSchema, () => ({
        tools: [],
      }));
    }

    return server;
  }
}
