import type { Request, Response } from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { McpService } from "../service/mcp.service.js";
import { createScopedLogger } from "../../../common/logger/index.js";

const log = createScopedLogger("McpController");

export class McpController {
  static createHandler(readonlyEndpoint: boolean) {
    return async (req: Request, res: Response): Promise<void> => {
      const token = req.mcpToken!;
      const endpoint = req.mcpEndpoint;
      const effectiveReadonly = endpoint
        ? endpoint.readonlyOnly
        : readonlyEndpoint;

      const server = McpService.createScopedServer(
        token,
        effectiveReadonly,
        endpoint?.providerIds,
        endpoint
          ? {
              endpointSlug: endpoint.slug,
              toolFilterMode: endpoint.toolFilterMode,
              toolList: endpoint.toolList,
            }
          : undefined,
      );

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });

      res.on("close", () => {
        transport.close().catch(() => {});
        server.close().catch(() => {});
      });

      try {
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
      } catch (err) {
        log.error(
          { err, readonlyEndpoint: effectiveReadonly, slug: endpoint?.slug },
          "MCP Streamable HTTP error",
        );
        if (!res.headersSent) {
          res.status(500).json({
            jsonrpc: "2.0",
            error: { code: -32603, message: "Internal MCP server error" },
            id: null,
          });
        }
      }
    };
  }
}
