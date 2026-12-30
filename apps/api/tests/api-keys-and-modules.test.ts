import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { McpAuthType, McpScope, UserRole } from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { eq } = await import("drizzle-orm");
const { users } = await import("../src/features/auth/schema/auth.schema.js");
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const {
  McpProviderRegistry,
  McpService,
  MCP_TOOLS_CATALOG,
  defineMcpModule,
  defineTool,
} = await import("../src/features/mcp/service/mcp.service.js");
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let adminToken: string;
let operatorToken: string;
let viewerToken: string;

async function mcpRpc(
  endpoint: "/mcp" | "/mcp-readonly",
  headers: Record<string, string>,
  method: string,
  params: Record<string, unknown> = {},
) {
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...headers,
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
      // keep raw text
    }
  }
  return { status: res.status, headers: res.headers, body };
}

describe("Scoped API Keys & Generic MCP Module Registry", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();

    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Failed to bind test port");
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // First user gets ADMIN role
    const adminRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "keyadmin",
        email: "admin-keys@local.test",
        name: "Key Admin",
        password: "KeyAdminPassword#1",
      }),
    });
    adminToken = ((await adminRes.json()) as { token: string }).token;

    // Second user gets OPERATOR role by default
    const operatorUser = await AuthService.upsertUser({
      sub: "local:operator-keys@local.test",
      email: "operator-keys@local.test",
      name: "Key Operator",
      provider: "local",
    });
    assert.equal(operatorUser.role, UserRole.OPERATOR);
    operatorToken = AuthService.signSessionToken(operatorUser);

    // Third user downgraded to VIEWER for strict read-only RBAC testing
    const viewerUser = await AuthService.upsertUser({
      sub: "local:viewer-keys@local.test",
      email: "viewer-keys@local.test",
      name: "Key Viewer",
      provider: "local",
    });
    db.update(users)
      .set({ role: UserRole.VIEWER })
      .where(eq(users.id, viewerUser.id))
      .run();
    viewerToken = AuthService.signSessionToken({
      ...viewerUser,
      role: UserRole.VIEWER,
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("authenticates /mcp via Bearer and X-API-Key, blocks Dashboard API, records audit, and enforces revocation", async () => {
    const createRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Local IDE Client",
        scopes: [McpScope.READ],
        allowedServerIds: ["srv_local"],
        expiresInDays: 30,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as {
      apiKey: { id: string; keyPrefix: string; name: string };
      secret: string;
    };
    assert.ok(created.secret.startsWith("pmcp_k_"));
    assert.equal(created.apiKey.name, "Local IDE Client");

    // 1. Listing API keys must NEVER expose raw secret
    const listRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(listRes.status, 200);
    const listText = await listRes.text();
    assert.ok(!listText.includes(created.secret));

    // 2. Bearer auth against /mcp works
    const bearerCall = await mcpRpc(
      "/mcp",
      { Authorization: `Bearer ${created.secret}` },
      "tools/call",
      { name: "list_servers", arguments: {} },
    );
    assert.equal(bearerCall.status, 200);
    const bearerJson = bearerCall.body as {
      result?: { content?: Array<{ text?: string }> };
    };
    assert.match(bearerJson.result?.content?.[0]?.text ?? "", /srv_local/);

    // 3. X-API-Key header against /mcp works
    const headerCall = await mcpRpc(
      "/mcp",
      { "X-API-Key": created.secret },
      "tools/call",
      { name: "list_servers", arguments: {} },
    );
    assert.equal(headerCall.status, 200);

    // 4. API key MUST be rejected on Dashboard API
    const dashRes = await fetch(`${baseUrl}/api/v1/servers`, {
      headers: { Authorization: `Bearer ${created.secret}` },
    });
    assert.equal(dashRes.status, 401);

    // 5. Audit log records API key attribution
    const auditRes = await fetch(`${baseUrl}/api/v1/audit?toolName=list_servers`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    const auditJson = (await auditRes.json()) as {
      items: Array<{ clientName: string | null }>;
    };
    assert.ok(
      auditJson.items.some((e) => e.clientName === "API Key: Local IDE Client"),
    );

    // 6. Revoking the API key immediately rejects further calls
    const revokeRes = await fetch(
      `${baseUrl}/api/v1/api-keys/${created.apiKey.id}/revoke`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(revokeRes.status, 200);

    const afterRevoke = await mcpRpc(
      "/mcp",
      { Authorization: `Bearer ${created.secret}` },
      "tools/call",
      { name: "list_servers", arguments: {} },
    );
    assert.equal(afterRevoke.status, 401);
  });

  it("enforces readonlyOnly API keys on /mcp vs /mcp-readonly and RBAC scope restrictions", async () => {
    // OPERATOR cannot request mcp:admin
    const operatorAdmin = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({
        name: "Operator Escalation",
        scopes: [McpScope.ADMIN],
        allowedServerIds: ["srv_local"],
      }),
    });
    assert.equal(operatorAdmin.status, 403);

    // VIEWER cannot request mcp:exec
    const viewerExec = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerToken}`,
      },
      body: JSON.stringify({
        name: "Viewer Escalation",
        scopes: [McpScope.READ, McpScope.EXEC],
        allowedServerIds: ["srv_local"],
      }),
    });
    assert.equal(viewerExec.status, 403);

    // Admin creates readonlyOnly key
    const roRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "RO Monitor",
        scopes: [McpScope.READ, McpScope.EXEC],
        allowedServerIds: ["srv_local"],
        readonlyOnly: true,
      }),
    });
    assert.equal(roRes.status, 201);
    const { apiKey, secret } = (await roRes.json()) as {
      apiKey: { scopes: McpScope[]; readonlyOnly: boolean };
      secret: string;
    };
    assert.equal(apiKey.readonlyOnly, true);
    assert.deepEqual(apiKey.scopes, [McpScope.READ]);

    // Blocked on /mcp with 403
    const onRw = await mcpRpc(
      "/mcp",
      { Authorization: `Bearer ${secret}` },
      "tools/list",
    );
    assert.equal(onRw.status, 403);

    // Allowed on /mcp-readonly
    const onRo = await mcpRpc(
      "/mcp-readonly",
      { Authorization: `Bearer ${secret}` },
      "tools/list",
    );
    assert.equal(onRo.status, 200);
  });

  it("auto-introspects module catalog and enforces allowedModules scoping via McpProviderRegistry", async () => {
    // Built-in server-ops module metadata & auto-introspected catalog
    const modules = McpService.listModules();
    assert.ok(modules.some((m) => m.id === "server-ops" && m.toolCount === 19));
    const listDirTool = MCP_TOOLS_CATALOG.find((t) => t.name === "list_dir");
    assert.ok(listDirTool);
    assert.equal(listDirTool.moduleId, "server-ops");
    const pathParam = listDirTool.parameters.find((p) => p.name === "path");
    assert.ok(pathParam);
    assert.equal(pathParam.required, false);
    assert.equal(pathParam.defaultValue, "/");

    // Module scoping on API key: restricting to a non-matching module hides server-ops tools
    const scopedRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Other Module Only",
        scopes: [McpScope.READ],
        allowedServerIds: ["srv_local"],
        allowedModules: ["other-module"],
      }),
    });
    const { secret } = (await scopedRes.json()) as { secret: string };
    const listTools = await mcpRpc(
      "/mcp",
      { Authorization: `Bearer ${secret}` },
      "tools/list",
    );
    assert.equal(listTools.status, 200);
    const tools = (
      listTools.body as { result?: { tools?: Array<{ name: string }> } }
    ).result?.tools;
    assert.deepEqual(tools, []);

    // Custom module definition works cleanly on an isolated McpProviderRegistry
    const customMod = defineMcpModule({
      id: "echo-demo",
      name: "Echo Demo",
      description: "Generic test module",
      version: "1.0.0",
      tools: [
        defineTool({
          name: "echo_ping",
          title: "Echo Ping",
          description: "Returns a greeting",
          requiredScope: McpScope.READ,
          readonlyAvailable: true,
          risk: "low",
          inputSchema: {
            message: z.string().default("pong").describe("Message to echo"),
          },
          exampleArgs: { message: "hello" },
          handler: async ({ message }) => ({ echoed: message }),
        }),
      ],
    });

    const registry = new McpProviderRegistry().registerModule(customMod);
    assert.equal(registry.listModules().length, 1);
    const catalog = registry.getToolCatalog();
    assert.equal(catalog.length, 1);
    assert.equal(catalog[0]!.moduleId, "echo-demo");
    assert.equal(catalog[0]!.parameters[0]!.defaultValue, "pong");

    const dummyServer = new McpServer({ name: "test-custom", version: "1.0.0" });
    registry.mountIntoServer(
      dummyServer,
      {
        authType: McpAuthType.API_KEY,
        tokenId: "key_test",
        clientId: "key_test",
        clientName: "API Key: Test",
        userId: "u_1",
        userName: "Tester",
        userEmail: null,
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: ["echo-demo"],
        resource: null,
        expiresAt: Number.MAX_SAFE_INTEGER,
      },
      { readonlyEndpoint: true },
    );
    assert.ok(dummyServer);
  });
});
