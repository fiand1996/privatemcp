import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { eq } from "drizzle-orm";
import express from "express";
import {
  JobStatus,
  UpstreamAuthType,
  UpstreamTransport,
  UserRole,
  type AsyncJobDetail,
  type DashboardRuntimeResponse,
  type EvictProviderPoolResult,
  type SyncProviderResult,
  type UpstreamProviderDetail,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.ENABLE_STDIO_PROVIDERS = "true";
process.env.UPSTREAM_HTTP_IDLE_TIMEOUT_MS = "180000";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-dashboard-runtime-jwt-secret-1234567890123456";
process.env.ENCRYPTION_KEY = "test-dashboard-runtime-enc-key-1234567890123456";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { auditLogs } = await import(
  "../src/features/audit/schema/audit.schema.js"
);
const { users } = await import("../src/features/auth/schema/auth.schema.js");
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { JobsService } = await import(
  "../src/features/jobs/service/jobs.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { upstreamHttpPool } = await import(
  "../src/features/providers/drivers/upstream-http.driver.js"
);
const { stdioProviderPool } = await import(
  "../src/features/providers/drivers/stdio-pool.driver.js"
);
const { default: app } = await import("../src/app.js");

const HTTP_BEARER_SECRET = "runtime-http-secret-must-not-leak-777";
const STDIO_ENV_SECRET = "runtime-stdio-secret-must-not-leak-888";

let mainServer: http.Server;
let baseUrl: string;
let mockHttpServer: http.Server;
let mockHttpUrl: string;
let tempDir: string;
let mockStdioScript: string;

let adminUserId: string;
let adminToken: string;
let operatorUserId: string;
let operatorToken: string;
let viewerToken: string;
let localServerId: string;

describe("Dashboard Live Runtime Monitor (Pools, Eviction RBAC & Jobs)", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();
    localServerId = ServersService.list()[0]!.id;

    // 1. Minimal Streamable HTTP MCP mock server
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
      if (req.headers.authorization !== `Bearer ${HTTP_BEARER_SECRET}`) {
        res.status(401).json({ error: "unauthorized" });
        return;
      }
      const rpc = req.body as { id?: unknown; method?: string };
      if (rpc.method === "initialize") {
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: "2025-03-26",
            capabilities: { tools: {} },
            serverInfo: { name: "mock-runtime-http", version: "1.0.0" },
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
                name: "runtime_ping",
                description: "Ping",
                inputSchema: { type: "object", properties: {} },
                annotations: { readOnlyHint: true },
              },
            ],
          },
        });
        return;
      }
      res.status(400).end();
    });
    mockHttpServer = http.createServer(mockApp);
    await new Promise<void>((resolve) =>
      mockHttpServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const mockAddr = mockHttpServer.address();
    if (!mockAddr || typeof mockAddr === "string") throw new Error("bind failed");
    mockHttpUrl = `http://127.0.0.1:${mockAddr.port}/mcp`;

    // 2. Minimal local stdio MCP server script
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "privatemcp-runtime-"));
    mockStdioScript = path.join(tempDir, "mock-stdio.mjs");
    const sdkServerMcpPath = path.resolve(
      process.cwd(),
      "node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js",
    );
    const sdkServerStdioPath = path.resolve(
      process.cwd(),
      "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js",
    );
    await fs.writeFile(
      mockStdioScript,
      `
import { McpServer } from ${JSON.stringify(sdkServerMcpPath)};
import { StdioServerTransport } from ${JSON.stringify(sdkServerStdioPath)};

const server = new McpServer({ name: "mock-runtime-stdio", version: "1.0.0" });
server.registerTool(
  "stdio_ping",
  { title: "Stdio Ping", description: "Ping", annotations: { readOnlyHint: true } },
  async () => ({ content: [{ type: "text", text: "pong" }] }),
);
const transport = new StdioServerTransport();
await server.connect(transport);
`,
      "utf8",
    );

    // 3. Start main API server
    mainServer = http.createServer(app);
    await new Promise<void>((resolve) =>
      mainServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = mainServer.address();
    if (!addr || typeof addr === "string") throw new Error("bind failed");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "runtimeadmin",
        email: "runtimeadmin@example.test",
        name: "Runtime Admin",
        password: "RuntimeAdminPassword#1",
      }),
    });
    assert.equal(setupRes.status, 201);
    const setupJson = (await setupRes.json()) as {
      token: string;
      user: { id: string };
    };
    adminToken = setupJson.token;
    adminUserId = setupJson.user.id;

    const now = Date.now();
    operatorUserId = "usr_runtime_operator";
    db.insert(users)
      .values([
        {
          id: operatorUserId,
          sub: "local:runtimeoperator",
          username: "runtimeoperator",
          email: "operator@example.test",
          passwordHash: null,
          name: "Runtime Operator",
          picture: null,
          role: UserRole.OPERATOR,
          provider: "local",
          tokenVersion: 0,
          createdAt: now,
          lastLoginAt: now,
        },
        {
          id: "usr_runtime_viewer",
          sub: "local:runtimeviewer",
          username: "runtimeviewer",
          email: "viewer@example.test",
          passwordHash: null,
          name: "Runtime Viewer",
          picture: null,
          role: UserRole.VIEWER,
          provider: "local",
          tokenVersion: 0,
          createdAt: now,
          lastLoginAt: now,
        },
      ])
      .run();

    operatorToken = AuthService.signSessionToken(
      {
        id: operatorUserId,
        sub: "local:runtimeoperator",
        username: "runtimeoperator",
        email: "operator@example.test",
        name: "Runtime Operator",
        picture: null,
        role: UserRole.OPERATOR,
        provider: "local",
        hasPassword: false,
        createdAt: now,
        lastLoginAt: now,
      },
      0,
    );
    viewerToken = AuthService.signSessionToken(
      {
        id: "usr_runtime_viewer",
        sub: "local:runtimeviewer",
        username: "runtimeviewer",
        email: "viewer@example.test",
        name: "Runtime Viewer",
        picture: null,
        role: UserRole.VIEWER,
        provider: "local",
        hasPassword: false,
        createdAt: now,
        lastLoginAt: now,
      },
      0,
    );
  });

  after(async () => {
    JobsService.cancelAllRunning("test cleanup");
    await Promise.all([
      upstreamHttpPool.shutdownAll(),
      stdioProviderPool.shutdownAll(),
    ]);
    await new Promise<void>((resolve) => mainServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockHttpServer.close(() => resolve()));
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  });

  it("exposes active HTTP/SSE and stdio pools without leaking secrets, enforces eviction RBAC + audit, and documents OpenAPI routes", async () => {
    // Unauthenticated rejected
    const unauth = await fetch(`${baseUrl}/api/v1/dashboard/runtime`);
    assert.equal(unauth.status, 401);

    // OpenAPI spec documents new runtime & pool eviction endpoints
    const specRes = await fetch(`${baseUrl}/api/openapi.json`);
    assert.equal(specRes.status, 200);
    const spec = (await specRes.json()) as { paths: Record<string, unknown> };
    assert.ok(spec.paths["/api/v1/dashboard/runtime"]);
    assert.ok(spec.paths["/api/v1/providers/{id}/pool/evict"]);

    // 1. Register & sync Streamable HTTP provider (creates active HTTP pool session)
    const httpProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "rt-http",
        name: "Runtime HTTP MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: mockHttpUrl,
        authType: UpstreamAuthType.BEARER,
        authSecret: HTTP_BEARER_SECRET,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(httpProvRes.status, 201);
    const httpProv = (await httpProvRes.json()) as UpstreamProviderDetail;

    const httpSync = (await (
      await fetch(`${baseUrl}/api/v1/providers/${httpProv.id}/sync`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as SyncProviderResult;
    assert.equal(httpSync.ok, true);

    // 2. Register & sync stdio provider (spawns active pooled child process)
    const stdioProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "rt-stdio",
        name: "Runtime Stdio MCP",
        transport: UpstreamTransport.STDIO,
        command: process.execPath,
        args: [mockStdioScript],
        env: { SECRET_STDIO_TOKEN: STDIO_ENV_SECRET },
      }),
    });
    assert.equal(stdioProvRes.status, 201);
    const stdioProv = (await stdioProvRes.json()) as UpstreamProviderDetail;

    const stdioSync = (await (
      await fetch(`${baseUrl}/api/v1/providers/${stdioProv.id}/sync`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as SyncProviderResult;
    assert.equal(stdioSync.ok, true);

    // 3. Inspect GET /api/v1/dashboard/runtime -> both pools listed, zero secret leakage
    const rtRes = await fetch(`${baseUrl}/api/v1/dashboard/runtime`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(rtRes.status, 200);
    const rtText = await rtRes.text();
    assert.equal(rtText.includes(HTTP_BEARER_SECRET), false);
    assert.equal(rtText.includes(STDIO_ENV_SECRET), false);
    assert.equal(rtText.includes("SECRET_STDIO_TOKEN"), false);

    const runtime = JSON.parse(rtText) as DashboardRuntimeResponse;
    const httpEntry = runtime.httpSessions.find(
      (s) => s.providerId === httpProv.id,
    );
    assert.ok(httpEntry);
    assert.equal(httpEntry.providerName, "Runtime HTTP MCP");
    assert.equal(httpEntry.providerSlug, "rt-http");
    assert.equal(httpEntry.transport, UpstreamTransport.STREAMABLE_HTTP);
    assert.ok(httpEntry.connectedAt > 0);
    assert.ok(httpEntry.lastUsedAt >= httpEntry.connectedAt);

    const stdioEntry = runtime.stdioProcesses.find(
      (p) => p.providerId === stdioProv.id,
    );
    assert.ok(stdioEntry);
    assert.equal(stdioEntry.providerName, "Runtime Stdio MCP");
    assert.equal(stdioEntry.providerSlug, "rt-stdio");
    assert.equal(stdioEntry.transport, UpstreamTransport.STDIO);
    assert.equal(typeof stdioEntry.pid, "number");
    assert.ok((stdioEntry.pid ?? 0) > 0);

    // 4. Eviction RBAC: VIEWER is forbidden (403)
    const viewerEvict = await fetch(
      `${baseUrl}/api/v1/providers/${httpProv.id}/pool/evict`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${viewerToken}` },
      },
    );
    assert.equal(viewerEvict.status, 403);

    // Unknown provider returns 404
    const missingEvict = await fetch(
      `${baseUrl}/api/v1/providers/prv_nonexistent/pool/evict`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${operatorToken}` },
      },
    );
    assert.equal(missingEvict.status, 404);

    // 5. OPERATOR can evict HTTP session -> evicted: true + audit entry + removed from runtime
    const opEvictRes = await fetch(
      `${baseUrl}/api/v1/providers/${httpProv.id}/pool/evict`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${operatorToken}` },
      },
    );
    assert.equal(opEvictRes.status, 200);
    const opEvict = (await opEvictRes.json()) as EvictProviderPoolResult;
    assert.equal(opEvict.ok, true);
    assert.equal(opEvict.evicted, true);

    const evictAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, httpProv.id))
      .all()
      .find((r) => r.action === "provider.pool.evicted");
    assert.ok(evictAudit);
    assert.equal(evictAudit.userId, operatorUserId);

    // 6. ADMIN can evict stdio process -> removed from runtime
    const adminEvictRes = await fetch(
      `${baseUrl}/api/v1/providers/${stdioProv.id}/pool/evict`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(adminEvictRes.status, 200);
    const adminEvict = (await adminEvictRes.json()) as EvictProviderPoolResult;
    assert.equal(adminEvict.evicted, true);

    const afterEvict = (await (
      await fetch(`${baseUrl}/api/v1/dashboard/runtime`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as DashboardRuntimeResponse;
    assert.equal(
      afterEvict.httpSessions.some((s) => s.providerId === httpProv.id),
      false,
    );
    assert.equal(
      afterEvict.stdioProcesses.some((p) => p.providerId === stdioProv.id),
      false,
    );
  });

  it("shows running/recent background jobs scoped by role, allows output inspection, and enforces cancel RBAC", async () => {
    const adminJob = JobsService.startJob({
      serverId: localServerId,
      command: "echo admin-job-out; echo admin-job-err >&2; sleep 15",
      userId: adminUserId,
      userName: "Runtime Admin",
      clientId: "test-client",
      clientName: "Test Client",
    });

    const operatorJob = JobsService.startJob({
      serverId: localServerId,
      command: "echo op-job-out; sleep 15",
      userId: operatorUserId,
      userName: "Runtime Operator",
      clientId: "test-client",
      clientName: "Test Client",
    });

    // Poll until stdout/stderr have flushed (avoids fixed-sleep flakiness on slow CI runners)
    let detail: AsyncJobDetail | null = null;
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const detailRes = await fetch(`${baseUrl}/api/v1/jobs/${adminJob.id}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      assert.equal(detailRes.status, 200);
      const body = (await detailRes.json()) as { job: AsyncJobDetail };
      detail = body.job;
      if (
        /admin-job-out/.test(detail.stdout) &&
        /admin-job-err/.test(detail.stderr)
      ) {
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }

    // ADMIN sees both jobs in GET /api/v1/dashboard/runtime
    const adminRt = (await (
      await fetch(`${baseUrl}/api/v1/dashboard/runtime`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as DashboardRuntimeResponse;
    assert.ok(adminRt.jobs.some((j) => j.id === adminJob.id));
    assert.ok(adminRt.jobs.some((j) => j.id === operatorJob.id));

    // OPERATOR sees ONLY their own job
    const opRt = (await (
      await fetch(`${baseUrl}/api/v1/dashboard/runtime`, {
        headers: { Authorization: `Bearer ${operatorToken}` },
      })
    ).json()) as DashboardRuntimeResponse;
    assert.equal(opRt.jobs.some((j) => j.id === operatorJob.id), true);
    assert.equal(opRt.jobs.some((j) => j.id === adminJob.id), false);

    // VIEWER cannot cancel running jobs (403)
    const viewerCancel = await fetch(
      `${baseUrl}/api/v1/jobs/${adminJob.id}/cancel`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${viewerToken}` },
      },
    );
    assert.equal(viewerCancel.status, 403);

    // Inspect stdout/stderr captured from GET /api/v1/jobs/:id
    assert.ok(detail);
    assert.equal(detail.status, JobStatus.RUNNING);
    assert.match(detail.stdout, /admin-job-out/);
    assert.match(detail.stderr, /admin-job-err/);

    // OPERATOR cancels own job; ADMIN cancels admin job
    const opCancelRes = await fetch(
      `${baseUrl}/api/v1/jobs/${operatorJob.id}/cancel`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${operatorToken}` },
      },
    );
    assert.equal(opCancelRes.status, 200);
    const { job: opCancelled } = (await opCancelRes.json()) as {
      job: { status: JobStatus };
    };
    assert.equal(opCancelled.status, JobStatus.CANCELLED);

    const adminCancelRes = await fetch(
      `${baseUrl}/api/v1/jobs/${adminJob.id}/cancel`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(adminCancelRes.status, 200);
    const { job: adminCancelled } = (await adminCancelRes.json()) as {
      job: { status: JobStatus };
    };
    assert.equal(adminCancelled.status, JobStatus.CANCELLED);
  });
});
