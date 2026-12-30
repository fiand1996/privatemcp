import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { eq } from "drizzle-orm";
import express from "express";
import {
  AuditAuthType,
  AuditCategory,
  AuditStatus,
  McpScope,
  UpstreamAuthType,
  UpstreamTransport,
  UserRole,
  type TestToolResult,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-playground-jwt-secret-12345678901234567890";
process.env.ENCRYPTION_KEY = "test-playground-enc-key-12345678901234567890";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { auditLogs } = await import(
  "../src/features/audit/schema/audit.schema.js"
);
const { users } = await import("../src/features/auth/schema/auth.schema.js");
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { upstreamHttpPool } = await import(
  "../src/features/providers/drivers/upstream-http.driver.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let mockUpstreamServer: http.Server;
let mockUpstreamUrl: string;
let adminToken: string;
let operatorToken: string;
let viewerToken: string;

describe("Dashboard Tool Playground API", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();

    // Mock upstream Streamable HTTP MCP server
    const mockApp = express();
    mockApp.use(express.json());
    mockApp.all("/mcp", (req, res) => {
      if (req.method === "GET") {
        res.status(405).end();
        return;
      }
      if (req.method === "DELETE") {
        res.status(200).end();
        return;
      }
      const rpc = req.body as {
        id?: unknown;
        method?: string;
        params?: { name?: string; arguments?: Record<string, unknown> };
      };
      if (rpc.method === "initialize") {
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: "2025-03-26",
            capabilities: { tools: {} },
            serverInfo: { name: "playground-upstream", version: "1.0.0" },
          },
        });
        return;
      }
      if (rpc.method === "notifications/initialized") {
        res.status(202).end();
        return;
      }
      if (rpc.method === "tools/list") {
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            tools: [
              {
                name: "echo_secret",
                title: "Echo With Secret Arg",
                description: "Echoes note and returns structuredContent",
                inputSchema: {
                  type: "object",
                  properties: {
                    note: { type: "string" },
                    password: { type: "string" },
                  },
                  required: ["note"],
                },
                annotations: { readOnlyHint: true },
              },
              {
                name: "admin_only_action",
                title: "Admin Action",
                description: "Requires mcp:admin scope",
                inputSchema: { type: "object", properties: {} },
                annotations: { readOnlyHint: false, destructiveHint: true },
              },
              {
                name: "disabled_tool",
                title: "Disabled Tool",
                description: "Will be disabled by policy",
                inputSchema: { type: "object", properties: {} },
                annotations: { readOnlyHint: true },
              },
              {
                name: "delete_file",
                title: "Upstream Delete File",
                description:
                  "Collides with built-in server-ops delete_file under auto prefix mode",
                inputSchema: {
                  type: "object",
                  properties: {
                    repo_path: { type: "string" },
                    limit: { type: "integer" },
                  },
                  required: ["repo_path"],
                },
                annotations: { readOnlyHint: false, destructiveHint: true },
              },
            ],
          },
        });
        return;
      }
      if (rpc.method === "tools/call") {
        const name = rpc.params?.name;
        const args = rpc.params?.arguments ?? {};
        if (name === "echo_secret") {
          res.json({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              content: [
                {
                  type: "text",
                  text: `note=${String(args.note ?? "")}`,
                },
              ],
              structuredContent: {
                echoedNote: String(args.note ?? ""),
                hasPassword: Boolean(args.password),
              },
            },
          });
          return;
        }
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [{ type: "text", text: `executed:${name}` }],
          },
        });
        return;
      }
      res.status(400).end();
    });

    mockUpstreamServer = http.createServer(mockApp);
    await new Promise<void>((resolve) =>
      mockUpstreamServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const mAddr = mockUpstreamServer.address();
    if (!mAddr || typeof mAddr === "string") throw new Error("bind failed");
    mockUpstreamUrl = `http://127.0.0.1:${mAddr.port}/mcp`;

    server = http.createServer(app);
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("bind failed");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // 1. Setup ADMIN user
    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "pgadmin",
        email: "pgadmin@example.test",
        name: "Playground Admin",
        password: "PgAdminPassword#1",
      }),
    });
    adminToken = ((await setupRes.json()) as { token: string }).token;

    // 2. OPERATOR user
    const opUser = await AuthService.upsertUser({
      sub: "local:pgop@example.test",
      email: "pgop@example.test",
      name: "Playground Operator",
      provider: "local",
    });
    operatorToken = AuthService.signSessionToken(opUser);

    // 3. VIEWER user
    const viewerUser = await AuthService.upsertUser({
      sub: "local:pgviewer@example.test",
      email: "pgviewer@example.test",
      name: "Playground Viewer",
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
    await upstreamHttpPool.shutdownAll();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) =>
      mockUpstreamServer.close(() => resolve()),
    );
  });

  it("enforces RBAC, executes built-in tools with guardrails & read-only checks, and logs to audit_logs", async () => {
    // 1. Unauthenticated -> 401
    const unauthRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        moduleId: "server-ops",
        toolName: "list_servers",
        arguments: {},
      }),
    });
    assert.equal(unauthRes.status, 401);

    // 2. VIEWER -> 403
    const viewerRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerToken}`,
      },
      body: JSON.stringify({
        moduleId: "server-ops",
        toolName: "list_servers",
        arguments: {},
      }),
    });
    assert.equal(viewerRes.status, 403);

    // 3. MCP API Key cannot access /api/v1/tools/test -> 401
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Playground Blocked Key",
        scopes: [McpScope.READ],
        allowedServerIds: ["srv_local"],
        readonlyOnly: true,
      }),
    });
    const { secret: mcpKey } = (await keyRes.json()) as { secret: string };
    const keyBlocked = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${mcpKey}`,
      },
      body: JSON.stringify({
        moduleId: "server-ops",
        toolName: "list_servers",
      }),
    });
    assert.equal(keyBlocked.status, 401);

    // 4. Built-in tool execution (ADMIN) -> succeeds & audits with Web Dashboard + session auth + request context
    const okRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
        "User-Agent": "PlaygroundTestBrowser/1.0",
        "X-Request-Id": "req_playground_trace_1",
      },
      body: JSON.stringify({
        moduleId: "server-ops",
        toolName: "list_servers",
        arguments: {},
        readonly: true,
      }),
    });
    assert.equal(okRes.status, 200);
    const okBody = (await okRes.json()) as TestToolResult;
    assert.equal(okBody.ok, true);
    assert.equal(okBody.isError, false);
    assert.equal(okBody.readonly, true);
    assert.ok(okBody.durationMs >= 0);
    assert.match(okBody.content[0]?.text ?? "", /srv_local/);

    const listAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.toolName, "list_servers"))
      .all()
      .at(-1);
    assert.ok(listAudit);
    assert.equal(listAudit.category, AuditCategory.TOOL_CALL);
    assert.equal(listAudit.authType, AuditAuthType.SESSION);
    assert.equal(listAudit.clientName, "Web Dashboard");
    assert.equal(listAudit.endpointSlug, "playground-readonly");
    assert.equal(listAudit.status, AuditStatus.SUCCESS);
    assert.equal(listAudit.requestId, "req_playground_trace_1");
    assert.equal(listAudit.userAgent, "PlaygroundTestBrowser/1.0");
    assert.equal(listAudit.ipAddress, "127.0.0.1");

    // 5. Server guardrails block reading /etc/shadow & log DENIED in audit_logs
    const guardrailRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({
        moduleId: "server-ops",
        toolName: "read_file",
        arguments: { server_id: "srv_local", path: "/etc/shadow" },
      }),
    });
    assert.equal(guardrailRes.status, 200);
    const guardrailBody = (await guardrailRes.json()) as TestToolResult;
    assert.equal(guardrailBody.ok, false);
    assert.equal(guardrailBody.isError, true);
    assert.match(
      guardrailBody.content[0]?.text ?? "",
      /Access denied by server guardrail/i,
    );

    const deniedAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.toolName, "read_file"))
      .all()
      .at(-1);
    assert.ok(deniedAudit);
    assert.equal(deniedAudit.status, AuditStatus.DENIED);
    assert.equal(deniedAudit.clientName, "Web Dashboard");
    assert.equal(deniedAudit.authType, AuditAuthType.SESSION);

    // 6. Write tool rejected in read-only playground mode -> 403
    const roBlocked = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "server-ops",
        toolName: "write_file",
        arguments: {
          server_id: "srv_local",
          path: "/tmp/should-not-write.txt",
          content: "nope",
        },
        readonly: true,
      }),
    });
    assert.equal(roBlocked.status, 403);
  });

  it("executes upstream tools with structuredContent, redacts secret args in audit_logs, and enforces scope & policy", async () => {
    // Register and sync mock upstream provider
    const createProv = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "pg-upstream",
        name: "Playground Upstream",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: mockUpstreamUrl,
        authType: UpstreamAuthType.NONE,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(createProv.status, 201);
    const prov = (await createProv.json()) as { id: string };

    const syncRes = await fetch(`${baseUrl}/api/v1/providers/${prov.id}/sync`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(syncRes.status, 200);

    // Configure policies: admin_only_action requires mcp:admin, disabled_tool is disabled
    const policyRes = await fetch(
      `${baseUrl}/api/v1/providers/${prov.id}/tools`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          policies: {
            admin_only_action: {
              enabled: true,
              requiredScope: McpScope.ADMIN,
              readonlyAllowed: false,
            },
            disabled_tool: {
              enabled: false,
              requiredScope: McpScope.READ,
              readonlyAllowed: true,
            },
          },
        }),
      },
    );
    assert.equal(policyRes.status, 200);

    // 1. Invoke echo_secret -> returns content + structuredContent & redacts password in audit_logs
    const echoRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "echo_secret",
        arguments: {
          note: "hello-playground",
          password: "playground-secret-value-must-redact",
        },
      }),
    });
    assert.equal(echoRes.status, 200);
    const echoBody = (await echoRes.json()) as TestToolResult;
    assert.equal(echoBody.ok, true);
    assert.equal(echoBody.content[0]?.text, "note=hello-playground");
    assert.deepEqual(echoBody.structuredContent, {
      echoedNote: "hello-playground",
      hasPassword: true,
    });

    const echoAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.toolName, "echo_secret"))
      .all()
      .at(-1);
    assert.ok(echoAudit);
    assert.equal(echoAudit.clientName, "Web Dashboard");
    assert.equal(echoAudit.authType, AuditAuthType.SESSION);
    assert.equal(
      (echoAudit.argsJson ?? "").includes(
        "playground-secret-value-must-redact",
      ),
      false,
    );
    assert.match(echoAudit.argsJson ?? "", /\[REDACTED\]/);

    // 2. OPERATOR cannot run mcp:admin upstream tool; ADMIN can
    const opAdminRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "admin_only_action",
        arguments: {},
      }),
    });
    assert.equal(opAdminRes.status, 200);
    const opAdminBody = (await opAdminRes.json()) as TestToolResult;
    assert.equal(opAdminBody.ok, false);
    assert.equal(opAdminBody.isError, true);
    assert.match(opAdminBody.content[0]?.text ?? "", /Insufficient scope/i);

    const adminRunRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "admin_only_action",
        arguments: {},
      }),
    });
    assert.equal(adminRunRes.status, 200);
    const adminRunBody = (await adminRunRes.json()) as TestToolResult;
    assert.equal(adminRunBody.ok, true);
    assert.equal(adminRunBody.content[0]?.text, "executed:admin_only_action");

    // 3. Disabled upstream tool -> 404
    const disabledRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "disabled_tool",
        arguments: {},
      }),
    });
    assert.equal(disabledRes.status, 404);

    // 4. Missing required argument -> structured isError response (not 500)
    const invalidArgsRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "echo_secret",
        arguments: {},
      }),
    });
    assert.equal(invalidArgsRes.status, 200);
    const invalidArgsBody = (await invalidArgsRes.json()) as TestToolResult;
    assert.equal(invalidArgsBody.ok, false);
    assert.equal(invalidArgsBody.isError, true);

    // 5. Colliding upstream tool under prefixMode: "auto" (passed with globally prefixed name pg-upstream__delete_file)
    const collidingRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "pg-upstream__delete_file",
        arguments: { repo_path: "README.md", limit: 5 },
      }),
    });
    assert.equal(collidingRes.status, 200);
    const collidingBody = (await collidingRes.json()) as TestToolResult;
    assert.equal(collidingBody.ok, true);
    assert.equal(collidingBody.content[0]?.text, "executed:delete_file");

    // Colliding write tool in read-only mode returns 403 (not 404)
    const collidingRoRes = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "pg-upstream",
        toolName: "pg-upstream__delete_file",
        arguments: { repo_path: "README.md" },
        readonly: true,
      }),
    });
    assert.equal(collidingRoRes.status, 403);

    // 6. Unknown module -> 404
    const unknownMod = await fetch(`${baseUrl}/api/v1/tools/test`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        moduleId: "does-not-exist",
        toolName: "anything",
      }),
    });
    assert.equal(unknownMod.status, 404);
  });
});
