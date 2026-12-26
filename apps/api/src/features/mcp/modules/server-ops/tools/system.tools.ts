import { z } from "zod";
import { McpScope } from "@repo/contracts";
import { ServersService } from "../../../../servers/service/servers.service.js";
import { defineTool } from "../../../core/define-module.js";

export const systemTools = [
  defineTool({
    name: "list_servers",
    title: "List Authorized Servers",
    description:
      "List all servers that the user granted access to for this MCP session.",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {},
    exampleArgs: {},
    auditMeta: () => ({ serverId: null, args: {} }),
    handler: async (_args, ctx) =>
      ServersService.listByIds(ctx.token.allowedServerIds).map((s) => ({
        id: s.id,
        name: s.name,
        driver: s.driver,
        host: s.host,
        status: s.status,
        osInfo: s.osInfo,
        tags: s.tags,
      })),
  }),

  defineTool({
    name: "system_info",
    title: "Get Server System Info",
    description:
      "Inspect hostname, distro/OS, kernel, uptime, memory, disk usage, and CPU count on an authorized server.",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {
      server_id: z.string().describe("Target server ID from list_servers"),
    },
    exampleArgs: { server_id: "srv_local" },
    handler: async ({ server_id }) =>
      ServersService.getExecutor(server_id).executor.getSystemInfo(),
  }),
];
