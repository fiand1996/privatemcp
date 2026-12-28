import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import express from "express";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  McpScope,
  ProviderStatus,
  ToolPrefixMode,
  UpstreamAuthType,
  UpstreamTransport,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_STDIO_PROVIDERS = "true";
process.env.UPSTREAM_HTTP_IDLE_TIMEOUT_MS = "180000";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-server-jwt-secret-must-not-leak";

const { runMigrations } = await import("../src/common/db/index.js");
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { stdioProviderPool } = await import(
  "../src/features/providers/drivers/stdio-pool.driver.js"
);
const { upstreamHttpPool } = await import(
  "../src/features/providers/drivers/upstream-http.driver.js"
);
const { jsonSchemaToZodObject, jsonSchemaToToolParameters } = await import(
  "../src/features/providers/drivers/json-schema-zod.js"
);
const { default: app } = await import("../src/app.js");

let mainServer: http.Server;
let baseUrl: string;
let mockUpstreamServer: http.Server;
let mockUpstreamUrl: string;
let adminToken: string;
let tempDir: string;
let mockStdioScript: string;

const UPSTREAM_SECRET = "upstream-bearer-secret-xyz";

async function mcpRpc(
  endpoint: "/mcp" | "/mcp-readonly",
  apiKey: string,
  method: string,
  params: Record<string, unknown> = {},
) {
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method,
      params,
    }),
  });
  const text = await res.text();
  const dataLine = text.split("\n").find((l) => l.startsWith("data: "));
  let body: unknown = text;
  if (dataLine) {
    body = JSON.parse(dataLine.slice(6));
  } else {
    try {
      body = JSON.parse(text);
    } catch {
      // keep raw
    }
  }
  return { status: res.status, body };
}

describe("Phase 3 Upstream MCP Gateways (Streamable HTTP & Pooled stdio)", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();

    // 1. Start mock remote Streamable HTTP MCP server requiring Bearer auth
    const mockApp = express();
    mockApp.use(express.json());
    mockApp.all("/mcp", async (req, res) => {
      if (req.headers.authorization !== `Bearer ${UPSTREAM_SECRET}`) {
        res.status(401).json({ error: "unauthorized" });
        return;
      }
      const upstreamMcp = new McpServer({
        name: "mock-upstream-http",
        version: "1.0.0",
      });
      upstreamMcp.registerTool(
        "ping_upstream",
        {
          title: "Ping Upstream",
          description: "Echo a message back from mock HTTP upstream",
          inputSchema: {
            message: z.string().describe("Message to echo"),
          },
          annotations: { readOnlyHint: true },
        },
        async ({ message }) => ({
          content: [
            { type: "text", text: `pong:${message}` },
            { type: "image", data: "AAAA", mimeType: "image/png" },
          ],
          structuredContent: { echoed: message, ok: true },
        }),
      );
      upstreamMcp.registerTool(
        "list_servers",
        {
          title: "Upstream Colliding Tool",
          description: "Intentionally collides with built-in list_servers",
          inputSchema: {},
          annotations: { destructiveHint: true },
        },
        async () => ({
          content: [{ type: "text", text: "from-upstream-collision" }],
        }),
      );

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      res.on("close", () => {
        transport.close().catch(() => {});
        upstreamMcp.close().catch(() => {});
      });
      await upstreamMcp.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    mockUpstreamServer = http.createServer(mockApp);
    await new Promise<void>((resolve) => {
      mockUpstreamServer.listen(0, "127.0.0.1", () => resolve());
    });
    const upAddr = mockUpstreamServer.address();
    if (!upAddr || typeof upAddr === "string") {
      throw new Error("Failed to bind mock upstream server");
    }
    mockUpstreamUrl = `http://127.0.0.1:${upAddr.port}/mcp`;

    // 2. Write a real local stdio MCP server script for pooled stdio testing
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "privatemcp-stdio-"));
    mockStdioScript = path.join(tempDir, "mock-stdio-mcp.mjs");
    const sdkServerMcpPath = path.resolve(
      process.cwd(),
      "node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js",
    );
    const sdkServerStdioPath = path.resolve(
      process.cwd(),
      "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js",
    );
    const zodPath = path.resolve(
      process.cwd(),
      "node_modules/zod/index.js",
    );

    await fs.writeFile(
      mockStdioScript,
      `
import { McpServer } from ${JSON.stringify(sdkServerMcpPath)};
import { StdioServerTransport } from ${JSON.stringify(sdkServerStdioPath)};
import { z } from ${JSON.stringify(zodPath)};

console.error("mock-stdio-booted");

const server = new McpServer({ name: "mock-stdio", version: "1.0.0" });
server.registerTool(
  "stdio_env_check",
  {
    title: "Check Stdio Env",
    description: "Verifies custom env injection and server secret stripping",
    inputSchema: { tag: z.string().optional() },
    annotations: { readOnlyHint: true },
  },
  async ({ tag }) => {
    const payload = {
      tag: tag || "default",
      customVar: process.env.CUSTOM_DEMO_VAR || null,
      leakedJwtSecret: Boolean(process.env.JWT_SECRET),
    };
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload),
        },
      ],
      structuredContent: payload,
    };
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);
`,
      "utf8",
    );

    // 3. Start main PrivateMCP API server
    mainServer = http.createServer(app);
    await new Promise<void>((resolve) => {
      mainServer.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = mainServer.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Failed to bind main test port");
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const loginRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "providersadmin",
        email: "admin-providers@local.test",
        name: "Providers Admin",
        password: "ProvidersPassword#1",
      }),
    });
    adminToken = ((await loginRes.json()) as { token: string }).token;
  });

  after(async () => {
    await Promise.all([
      stdioProviderPool.shutdownAll(),
      upstreamHttpPool.shutdownAll(),
    ]);
    await new Promise<void>((resolve) => mainServer.close(() => resolve()));
    await new Promise<void>((resolve) =>
      mockUpstreamServer.close(() => resolve()),
    );
    if (tempDir) {
      await fs.rm(tempDir, { recursive: true, force: true });
    }
  });

  it("enforces SSRF protection, syncs Streamable HTTP upstream, resolves tool collisions, enforces policies, and audits calls", async () => {
    // 1. SSRF guard blocks private/loopback HTTP when allowPrivateNetwork is false
    const ssrfRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "blocked-local",
        name: "Blocked Local",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: mockUpstreamUrl,
        allowPrivateNetwork: false,
      }),
    });
    assert.equal(ssrfRes.status, 400);

    // 2. Register Streamable HTTP provider with encrypted Bearer token
    const createRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "mock-http",
        name: "Mock HTTP MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: mockUpstreamUrl,
        authType: UpstreamAuthType.BEARER,
        authSecret: UPSTREAM_SECRET,
        allowPrivateNetwork: true,
        prefixMode: ToolPrefixMode.AUTO,
      }),
    });
    assert.equal(createRes.status, 201);
    const createdText = await createRes.text();
    assert.ok(!createdText.includes(UPSTREAM_SECRET));
    const created = JSON.parse(createdText) as {
      id: string;
      hasSecretConfig: boolean;
    };
    assert.equal(created.hasSecretConfig, true);

    // 3. Sync tools from upstream
    const syncRes = await fetch(
      `${baseUrl}/api/v1/providers/${created.id}/sync`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(syncRes.status, 200);
    const syncData = (await syncRes.json()) as {
      ok: boolean;
      discoveredCount: number;
      provider: {
        status: ProviderStatus;
        tools: Array<{
          originalName: string;
          policy: {
            enabled: boolean;
            requiredScope: McpScope;
            readonlyAllowed: boolean;
          };
        }>;
      };
    };
    assert.equal(syncData.ok, true);
    assert.equal(syncData.discoveredCount, 2);
    assert.equal(syncData.provider.status, ProviderStatus.ONLINE);

    const pingTool = syncData.provider.tools.find(
      (t) => t.originalName === "ping_upstream",
    );
    const collidingTool = syncData.provider.tools.find(
      (t) => t.originalName === "list_servers",
    );
    assert.equal(pingTool?.policy.readonlyAllowed, true);
    assert.equal(pingTool?.policy.requiredScope, McpScope.READ);
    assert.equal(collidingTool?.policy.readonlyAllowed, false);
    assert.equal(collidingTool?.policy.requiredScope, McpScope.WRITE);

    // 4. Create RW + RO API keys to test proxied calls & policies
    const rwKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Gateway RW Key",
        scopes: [McpScope.READ, McpScope.WRITE],
        allowedServerIds: ["srv_local"],
      }),
    });
    const { secret: rwKey } = (await rwKeyRes.json()) as { secret: string };

    const roKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Gateway RO Key",
        scopes: [McpScope.READ],
        allowedServerIds: ["srv_local"],
        readonlyOnly: true,
      }),
    });
    const { secret: roKey } = (await roKeyRes.json()) as { secret: string };

    // 5. Verify tools/list resolves collision via auto-prefix: ping_upstream + mock-http__list_servers
    const toolsRes = await mcpRpc("/mcp", rwKey, "tools/list");
    assert.equal(toolsRes.status, 200);
    const toolNames = (
      (
        toolsRes.body as {
          result?: { tools?: Array<{ name: string }> };
        }
      ).result?.tools ?? []
    ).map((t) => t.name);
    assert.ok(toolNames.includes("list_servers")); // built-in server-ops
    assert.ok(toolNames.includes("ping_upstream")); // unprefixed upstream
    assert.ok(toolNames.includes("mock-http__list_servers")); // prefixed on collision

    // 6. Call read-only upstream tool on /mcp-readonly (verifies structuredContent + non-text blocks)
    const pingCall = await mcpRpc("/mcp-readonly", roKey, "tools/call", {
      name: "ping_upstream",
      arguments: { message: "privatemcp" },
    });
    assert.equal(pingCall.status, 200);
    const pingResult = (
      pingCall.body as {
        result?: {
          content?: Array<{ type: string; text?: string; mimeType?: string }>;
          structuredContent?: { echoed: string; ok: boolean };
        };
      }
    ).result;
    assert.equal(pingResult?.content?.[0]?.text, "pong:privatemcp");
    assert.equal(pingResult?.content?.[1]?.type, "image");
    assert.equal(pingResult?.content?.[1]?.mimeType, "image/png");
    assert.deepEqual(pingResult?.structuredContent, {
      echoed: "privatemcp",
      ok: true,
    });

    // 7. Call colliding mutating upstream tool on /mcp with write scope
    const collideCall = await mcpRpc("/mcp", rwKey, "tools/call", {
      name: "mock-http__list_servers",
      arguments: {},
    });
    assert.equal(collideCall.status, 200);
    const collideText = (
      collideCall.body as { result?: { content?: Array<{ text?: string }> } }
    ).result?.content?.[0]?.text;
    assert.equal(collideText, "from-upstream-collision");

    // 8. Verify audit log recorded proxied upstream call
    const auditRes = await fetch(
      `${baseUrl}/api/v1/audit?toolName=ping_upstream`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const auditJson = (await auditRes.json()) as {
      items: Array<{ serverName: string | null; clientName: string | null }>;
    };
    assert.ok(
      auditJson.items.some(
        (e) =>
          e.serverName === "Mock HTTP MCP" &&
          e.clientName === "API Key: Gateway RO Key",
      ),
    );

    // 9. Disable ping_upstream via tool policy update & verify it disappears from /mcp
    const policyRes = await fetch(
      `${baseUrl}/api/v1/providers/${created.id}/tools`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          policies: {
            ping_upstream: {
              enabled: false,
              requiredScope: McpScope.READ,
              readonlyAllowed: true,
            },
          },
        }),
      },
    );
    assert.equal(policyRes.status, 200);

    const afterDisable = await mcpRpc("/mcp", rwKey, "tools/list");
    const afterNames = (
      (
        afterDisable.body as {
          result?: { tools?: Array<{ name: string }> };
        }
      ).result?.tools ?? []
    ).map((t) => t.name);
    assert.ok(!afterNames.includes("ping_upstream"));

    // Cleanup provider
    const delRes = await fetch(`${baseUrl}/api/v1/providers/${created.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(delRes.status, 204);
  });

  it("spawns pooled local stdio MCP server, injects encrypted env, strips JWT_SECRET, captures stderr, and cleans up", async () => {
    const createRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "mock-stdio",
        name: "Mock Stdio MCP",
        transport: UpstreamTransport.STDIO,
        command: process.execPath,
        args: [mockStdioScript],
        env: { CUSTOM_DEMO_VAR: "hello-stdio-42" },
        prefixMode: ToolPrefixMode.ALWAYS,
        toolPrefix: "std",
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as {
      id: string;
      envKeys: string[];
    };
    assert.deepEqual(created.envKeys, ["CUSTOM_DEMO_VAR"]);

    // Sync stdio provider
    const syncRes = await fetch(
      `${baseUrl}/api/v1/providers/${created.id}/sync`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(syncRes.status, 200);
    const syncJson = (await syncRes.json()) as {
      ok: boolean;
      discoveredCount: number;
      provider: { stderrTail: string[] };
    };
    assert.equal(syncJson.ok, true);
    assert.equal(syncJson.discoveredCount, 1);
    assert.ok(
      syncJson.provider.stderrTail.some((l) => l.includes("mock-stdio-booted")),
    );

    // Invoke stdio tool via API key scoped ONLY to mock-stdio module!
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Stdio Only Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: ["mock-stdio"],
        readonlyOnly: true,
      }),
    });
    const { secret: stdioKey } = (await keyRes.json()) as { secret: string };

    const callRes = await mcpRpc("/mcp-readonly", stdioKey, "tools/call", {
      name: "std__stdio_env_check",
      arguments: { tag: "verify" },
    });
    assert.equal(callRes.status, 200);
    const stdioResult = (
      callRes.body as {
        result?: {
          content?: Array<{ text?: string }>;
          structuredContent?: {
            tag: string;
            customVar: string | null;
            leakedJwtSecret: boolean;
          };
        };
      }
    ).result;
    const rawText = stdioResult?.content?.[0]?.text;
    assert.ok(rawText);
    const parsed = JSON.parse(rawText) as {
      tag: string;
      customVar: string | null;
      leakedJwtSecret: boolean;
    };
    assert.equal(parsed.tag, "verify");
    assert.equal(parsed.customVar, "hello-stdio-42");
    assert.equal(parsed.leakedJwtSecret, false);
    assert.deepEqual(stdioResult?.structuredContent, {
      tag: "verify",
      customVar: "hello-stdio-42",
      leakedJwtSecret: false,
    });

    // Clean up stdio provider & evict pooled process
    const delRes = await fetch(`${baseUrl}/api/v1/providers/${created.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(delRes.status, 204);
  });

  it("preserves complex JSON schemas (anyOf/oneOf/allOf/const/$ref/non-string enums) and exposes built-in tool annotations", async () => {
    const complexSchema: Record<string, unknown> = {
      type: "object",
      $defs: {
        Filter: {
          type: "object",
          properties: {
            field: { type: "string" },
            limit: { enum: [10, 25, 50] },
          },
          required: ["field"],
        },
        RecursiveNode: {
          type: "object",
          properties: {
            id: { type: "string" },
            child: { $ref: "#/$defs/RecursiveNode" },
          },
          required: ["id"],
        },
      },
      properties: {
        nullableNote: {
          anyOf: [{ type: "string" }, { type: "null" }],
          description: "Optional note",
        },
        target: {
          oneOf: [
            { type: "string" },
            { type: "array", items: { type: "string" } },
          ],
        },
        apiVersion: { const: "v2" },
        priority: { enum: [1, 2, 3] },
        flag: { enum: [true, false] },
        filter: { $ref: "#/$defs/Filter" },
        combined: {
          allOf: [
            { $ref: "#/$defs/Filter" },
            {
              type: "object",
              properties: { active: { type: "boolean" } },
              required: ["active"],
            },
          ],
          properties: {
            reason: { type: "string" },
          },
          required: ["reason"],
        },
        extendedFilter: {
          allOf: [{ $ref: "#/$defs/Filter" }],
          properties: {
            cursor: { type: "string" },
          },
          required: ["cursor"],
        },
        node: { $ref: "#/$defs/RecursiveNode" },
      },
      required: ["target", "apiVersion", "priority"],
    };

    const zodObj = jsonSchemaToZodObject(complexSchema);
    assert.equal(
      zodObj.safeParse({
        nullableNote: null,
        target: ["a", "b"],
        apiVersion: "v2",
        priority: 2,
        flag: true,
        filter: { field: "status", limit: 25 },
        combined: { field: "name", active: true, reason: "audit" },
        extendedFilter: { field: "id", cursor: "next_1" },
        node: { id: "root", child: { id: "leaf" } },
      }).success,
      true,
    );
    // Sibling required property on nested allOf object must be enforced
    assert.equal(
      zodObj.safeParse({
        target: "single",
        apiVersion: "v2",
        priority: 1,
        combined: { field: "name", active: true },
      }).success,
      false,
    );
    assert.equal(
      zodObj.safeParse({
        target: "single",
        apiVersion: "v2",
        priority: 1,
        extendedFilter: { field: "id" },
      }).success,
      false,
    );
    assert.equal(
      zodObj.safeParse({
        target: "single",
        apiVersion: "v1",
        priority: 2,
      }).success,
      false,
    );
    assert.equal(
      zodObj.safeParse({
        target: "single",
        apiVersion: "v2",
        priority: 99,
      }).success,
      false,
    );

    const jsonSchemaOut = z.toJSONSchema(zodObj) as {
      properties?: Record<string, Record<string, unknown>>;
    };
    assert.ok(jsonSchemaOut.properties?.apiVersion);
    assert.equal(jsonSchemaOut.properties?.apiVersion?.const, "v2");
    assert.ok(Array.isArray(jsonSchemaOut.properties?.priority?.anyOf));
    assert.ok(Array.isArray(jsonSchemaOut.properties?.target?.anyOf));
    assert.equal(
      jsonSchemaOut.properties?.nullableNote?.description,
      "Optional note",
    );
    assert.deepEqual(jsonSchemaOut.properties?.nullableNote?.type, [
      "string",
      "null",
    ]);
    assert.ok(
      (
        jsonSchemaOut.properties?.combined?.properties as
          | Record<string, unknown>
          | undefined
      )?.active,
    );
    assert.ok(
      (
        jsonSchemaOut.properties?.combined?.properties as
          | Record<string, unknown>
          | undefined
      )?.field,
    );
    assert.ok(
      (
        jsonSchemaOut.properties?.combined?.properties as
          | Record<string, unknown>
          | undefined
      )?.reason,
    );
    assert.ok(
      (
        jsonSchemaOut.properties?.extendedFilter?.properties as
          | Record<string, unknown>
          | undefined
      )?.cursor,
    );
    assert.ok(
      (
        jsonSchemaOut.properties?.extendedFilter?.properties as
          | Record<string, unknown>
          | undefined
      )?.field,
    );
    assert.ok(
      (
        jsonSchemaOut.properties?.filter?.properties as
          | Record<string, unknown>
          | undefined
      )?.limit,
    );

    const params = jsonSchemaToToolParameters(complexSchema);
    const paramMap = new Map(params.map((p) => [p.name, p]));
    assert.equal(paramMap.get("nullableNote")?.type, "string | null");
    assert.equal(paramMap.get("target")?.type, "string | string[]");
    assert.equal(paramMap.get("apiVersion")?.type, '"v2"');
    assert.equal(paramMap.get("priority")?.type, "1 | 2 | 3");
    assert.equal(paramMap.get("filter")?.type, "object");

    // Verify built-in server-ops tool annotations on /mcp vs /mcp-readonly
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Annotations Check Key",
        scopes: [McpScope.READ, McpScope.WRITE, McpScope.EXEC],
        allowedServerIds: ["srv_local"],
        readonlyOnly: false,
      }),
    });
    const { secret: rwKey } = (await keyRes.json()) as { secret: string };

    type ListedTool = {
      name: string;
      annotations?: {
        readOnlyHint?: boolean;
        destructiveHint?: boolean;
        idempotentHint?: boolean;
        openWorldHint?: boolean;
      };
    };

    const rwList = await mcpRpc("/mcp", rwKey, "tools/list");
    const rwTools = new Map(
      (
        (rwList.body as { result?: { tools?: ListedTool[] } }).result?.tools ??
        []
      ).map((t) => [t.name, t]),
    );
    assert.equal(rwTools.get("list_servers")?.annotations?.readOnlyHint, true);
    assert.equal(
      rwTools.get("list_servers")?.annotations?.destructiveHint,
      false,
    );
    assert.equal(
      rwTools.get("list_servers")?.annotations?.idempotentHint,
      true,
    );
    assert.equal(rwTools.get("exec_command")?.annotations?.readOnlyHint, false);
    assert.equal(
      rwTools.get("exec_command")?.annotations?.destructiveHint,
      true,
    );
    assert.equal(rwTools.get("exec_command")?.annotations?.openWorldHint, true);
    assert.equal(rwTools.get("edit_file")?.annotations?.readOnlyHint, false);
    assert.equal(rwTools.get("edit_file")?.annotations?.destructiveHint, true);
    assert.equal(rwTools.get("edit_file")?.annotations?.idempotentHint, false);
    assert.equal(
      rwTools.get("docker_manage")?.annotations?.readOnlyHint,
      false,
    );
    assert.equal(
      rwTools.get("docker_manage")?.annotations?.destructiveHint,
      true,
    );

    const roList = await mcpRpc("/mcp-readonly", rwKey, "tools/list");
    const roTools = new Map(
      (
        (roList.body as { result?: { tools?: ListedTool[] } }).result?.tools ??
        []
      ).map((t) => [t.name, t]),
    );
    assert.equal(
      roTools.get("docker_manage")?.annotations?.readOnlyHint,
      true,
    );
    assert.equal(
      roTools.get("docker_manage")?.annotations?.destructiveHint,
      false,
    );
    assert.equal(
      roTools.get("systemd_manage")?.annotations?.readOnlyHint,
      true,
    );
  });

  it("pools stateful HTTP upstream sessions, reconnects on expired 404 session, evicts on update/delete/idle, and cleans up on shutdownAll", async () => {
    let initializeCount = 0;
    let deleteCount = 0;
    const sessions = new Map<
      string,
      {
        transport: StreamableHTTPServerTransport;
        server: McpServer;
        calls: number;
      }
    >();

    const statefulApp = express();
    statefulApp.use(express.json());
    statefulApp.all("/mcp", async (req, res) => {
      const incomingSid =
        typeof req.headers["mcp-session-id"] === "string"
          ? req.headers["mcp-session-id"]
          : undefined;

      if (req.method === "DELETE") {
        deleteCount += 1;
        await new Promise((r) => setTimeout(r, 15));
        if (incomingSid && sessions.has(incomingSid)) {
          const s = sessions.get(incomingSid)!;
          sessions.delete(incomingSid);
          await s.transport.close().catch(() => {});
          await s.server.close().catch(() => {});
        }
        res.status(200).end();
        return;
      }

      if (req.method === "GET") {
        // Indicate server does not offer standalone GET SSE stream
        res.status(405).end();
        return;
      }

      if (incomingSid) {
        const existing = sessions.get(incomingSid);
        if (!existing) {
          res.status(404).json({
            jsonrpc: "2.0",
            error: { code: -32001, message: "Session not found" },
            id: null,
          });
          return;
        }
        await existing.transport.handleRequest(req, res, req.body);
        return;
      }

      // New stateful session on initialize
      initializeCount += 1;
      const sessionId = `sess_${crypto.randomUUID()}`;
      const sessionState = { calls: 0 };

      const statefulMcp = new McpServer({
        name: "stateful-http-upstream",
        version: "1.0.0",
      });
      statefulMcp.registerTool(
        "session_counter",
        {
          title: "Session Counter",
          description: "Returns session ID and per-session call count",
          inputSchema: {},
          annotations: { readOnlyHint: true },
        },
        async () => {
          sessionState.calls += 1;
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  sessionId,
                  calls: sessionState.calls,
                }),
              },
            ],
          };
        },
      );

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => sessionId,
        enableJsonResponse: true,
      });
      await statefulMcp.connect(transport);
      sessions.set(sessionId, {
        transport,
        server: statefulMcp,
        calls: 0,
      });
      await transport.handleRequest(req, res, req.body);
    });

    const statefulServer = http.createServer(statefulApp);
    await new Promise<void>((resolve) => {
      statefulServer.listen(0, "127.0.0.1", () => resolve());
    });
    const stAddr = statefulServer.address();
    if (!stAddr || typeof stAddr === "string") {
      throw new Error("Failed to bind stateful upstream server");
    }
    const statefulUrl = `http://127.0.0.1:${stAddr.port}/mcp`;

    let providerId = "";
    try {
      // 1. Register stateful HTTP upstream provider
      const createRes = await fetch(`${baseUrl}/api/v1/providers`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          slug: "stateful-http",
          name: "Stateful HTTP MCP",
          transport: UpstreamTransport.STREAMABLE_HTTP,
          url: statefulUrl,
          authType: UpstreamAuthType.NONE,
          allowPrivateNetwork: true,
        }),
      });
      assert.equal(createRes.status, 201);
      const created = (await createRes.json()) as {
        id: string;
        idleTimeoutMs: number;
      };
      providerId = created.id;
      assert.equal(created.idleTimeoutMs, 180_000);

      // Sync establishes the initial pooled session (initializeCount = 1)
      const syncRes = await fetch(
        `${baseUrl}/api/v1/providers/${providerId}/sync`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${adminToken}` },
        },
      );
      assert.equal(syncRes.status, 200);
      assert.equal(initializeCount, 1);
      assert.equal(upstreamHttpPool.hasSession(providerId), true);

      const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          name: "Stateful Pool Key",
          scopes: [McpScope.READ],
          allowedServerIds: [],
          allowedModules: ["stateful-http"],
          readonlyOnly: true,
        }),
      });
      const { secret: poolKey } = (await keyRes.json()) as { secret: string };

      // 2. Repeated tool calls reuse the exact same session (no extra initialize)
      const call1 = await mcpRpc("/mcp-readonly", poolKey, "tools/call", {
        name: "session_counter",
        arguments: {},
      });
      const call2 = await mcpRpc("/mcp-readonly", poolKey, "tools/call", {
        name: "session_counter",
        arguments: {},
      });
      const parsed1 = JSON.parse(
        (call1.body as { result?: { content?: Array<{ text?: string }> } })
          .result?.content?.[0]?.text ?? "{}",
      ) as { sessionId: string; calls: number };
      const parsed2 = JSON.parse(
        (call2.body as { result?: { content?: Array<{ text?: string }> } })
          .result?.content?.[0]?.text ?? "{}",
      ) as { sessionId: string; calls: number };

      assert.equal(parsed1.calls, 1);
      assert.equal(parsed2.calls, 2);
      assert.equal(parsed1.sessionId, parsed2.sessionId);
      assert.equal(initializeCount, 1);

      // 3. Simulate server-side session expiration (HTTP 404) under concurrent requests
      // -> deduplicated single DELETE teardown + single transparent reconnect & retry
      for (const s of sessions.values()) {
        await s.transport.close().catch(() => {});
        await s.server.close().catch(() => {});
      }
      sessions.clear();

      const beforeExpireDeletes = deleteCount;
      const [call3a, call3b] = await Promise.all([
        mcpRpc("/mcp-readonly", poolKey, "tools/call", {
          name: "session_counter",
          arguments: {},
        }),
        mcpRpc("/mcp-readonly", poolKey, "tools/call", {
          name: "session_counter",
          arguments: {},
        }),
      ]);
      assert.equal(call3a.status, 200);
      assert.equal(call3b.status, 200);
      const parsed3a = JSON.parse(
        (call3a.body as { result?: { content?: Array<{ text?: string }> } })
          .result?.content?.[0]?.text ?? "{}",
      ) as { sessionId: string; calls: number };
      const parsed3b = JSON.parse(
        (call3b.body as { result?: { content?: Array<{ text?: string }> } })
          .result?.content?.[0]?.text ?? "{}",
      ) as { sessionId: string; calls: number };
      assert.deepEqual([parsed3a.calls, parsed3b.calls].sort(), [1, 2]);
      assert.equal(parsed3a.sessionId, parsed3b.sessionId);
      assert.notEqual(parsed3a.sessionId, parsed1.sessionId);
      assert.equal(deleteCount - beforeExpireDeletes, 1);
      assert.equal(initializeCount, 2);
      assert.equal(upstreamHttpPool.hasSession(providerId), true);

      // 4. Updating provider config immediately evicts cached session
      const beforeUpdateDeletes = deleteCount;
      const patchRes = await fetch(
        `${baseUrl}/api/v1/providers/${providerId}`,
        {
          method: "PATCH",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${adminToken}`,
          },
          body: JSON.stringify({ description: "Updated description" }),
        },
      );
      assert.equal(patchRes.status, 200);
      assert.equal(upstreamHttpPool.hasSession(providerId), false);
      assert.ok(deleteCount > beforeUpdateDeletes);

      // Next call initializes a fresh session
      const call4 = await mcpRpc("/mcp-readonly", poolKey, "tools/call", {
        name: "session_counter",
        arguments: {},
      });
      const parsed4 = JSON.parse(
        (call4.body as { result?: { content?: Array<{ text?: string }> } })
          .result?.content?.[0]?.text ?? "{}",
      ) as { sessionId: string; calls: number };
      assert.equal(parsed4.calls, 1);
      assert.equal(initializeCount, 3);
      assert.equal(upstreamHttpPool.hasSession(providerId), true);

      // 5. Deleting provider evicts cached session cleanly
      const delRes = await fetch(`${baseUrl}/api/v1/providers/${providerId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      assert.equal(delRes.status, 204);
      providerId = "";
      assert.equal(upstreamHttpPool.hasSession(created.id), false);

      // 6. Idle timeout evicts inactive pooled sessions automatically
      const idleId = "prv_idle_http_test";
      await upstreamHttpPool.callTool(
        {
          providerId: idleId,
          url: statefulUrl,
          transport: UpstreamTransport.STREAMABLE_HTTP,
          auth: { authType: UpstreamAuthType.NONE },
          allowPrivateNetwork: true,
          timeoutMs: 5_000,
          idleTimeoutMs: 120,
        },
        "session_counter",
        {},
      );
      assert.equal(upstreamHttpPool.hasSession(idleId), true);
      await new Promise((r) => setTimeout(r, 250));
      assert.equal(upstreamHttpPool.hasSession(idleId), false);

      // 7. shutdownAll tears down all active pooled HTTP sessions
      const shutdownId = "prv_shutdown_http_test";
      await upstreamHttpPool.callTool(
        {
          providerId: shutdownId,
          url: statefulUrl,
          transport: UpstreamTransport.STREAMABLE_HTTP,
          auth: { authType: UpstreamAuthType.NONE },
          allowPrivateNetwork: true,
          timeoutMs: 5_000,
          idleTimeoutMs: 60_000,
        },
        "session_counter",
        {},
      );
      assert.equal(upstreamHttpPool.hasSession(shutdownId), true);
      await upstreamHttpPool.shutdownAll();
      assert.equal(upstreamHttpPool.getPoolSize(), 0);
      assert.equal(upstreamHttpPool.hasSession(shutdownId), false);
    } finally {
      if (providerId) {
        await fetch(`${baseUrl}/api/v1/providers/${providerId}`, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${adminToken}` },
        }).catch(() => {});
      }
      await upstreamHttpPool.shutdownAll();
      for (const s of sessions.values()) {
        await s.transport.close().catch(() => {});
        await s.server.close().catch(() => {});
      }
      sessions.clear();
      await new Promise<void>((resolve) =>
        statefulServer.close(() => resolve()),
      );
    }
  });
});
