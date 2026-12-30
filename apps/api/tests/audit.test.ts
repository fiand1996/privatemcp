import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { AuditCategory, AuditStatus } from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.JWT_SECRET = "test-audit-jwt-secret-12345678901234567890";
process.env.ENCRYPTION_KEY = "test-audit-enc-key-12345678901234567890";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.MCP_RATE_LIMIT_PER_MIN = "4";

const { runMigrations } = await import("../src/common/db/index.js");
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { AuditService } = await import(
  "../src/features/audit/service/audit.service.js"
);
const { ensureSftpDir } = await import(
  "../src/features/servers/drivers/ssh.driver.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let adminToken: string;

describe("Audit Logging Suite", () => {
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

    const loginRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "203.0.113.42, 10.0.0.1",
        "User-Agent": "PrivateMCP-AuditTest/1.0",
      },
      body: JSON.stringify({
        username: "auditadmin",
        email: "admin@audit.test",
        name: "Audit Admin",
        password: "AuditStrongPassword#1",
      }),
    });
    adminToken = ((await loginRes.json()) as { token: string }).token;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("records login, failed MCP auth, cross-endpoint denial, admin changes, and tool calls with IP & User-Agent", async () => {
    // 1. Trigger failed MCP auth (401) with custom CF-Connecting-IP & User-Agent
    const badAuth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: "Bearer pmcp_k_invalid_key_1234567890",
        "CF-Connecting-IP": "198.51.100.77",
        "User-Agent": "SuspiciousBot/2.1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(badAuth.status, 401);

    // 2. Create read-only API key (admin change)
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
        "X-Real-IP": "192.0.2.99",
        "User-Agent": "DashboardBrowser/9.0",
      },
      body: JSON.stringify({
        name: "RO Audit Key",
        scopes: ["mcp:read"],
        allowedServerIds: ["srv_local"],
        readonlyOnly: true,
      }),
    });
    assert.equal(keyRes.status, 201);
    const { secret } = (await keyRes.json()) as { secret: string };

    // 3. Trigger 403 denied access (readonly key on /mcp)
    const deniedWrite = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
        "X-Forwarded-For": "198.51.100.88",
        "User-Agent": "LocalMcpClient/1.0",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(deniedWrite.status, 403);

    // 4. Execute valid MCP tool call on /mcp-readonly
    const okTool = await fetch(`${baseUrl}/mcp-readonly`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
        "X-Forwarded-For": "198.51.100.88",
        "User-Agent": "LocalMcpClient/1.0",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "list_servers", arguments: {} },
      }),
    });
    assert.equal(okTool.status, 200);

    // 5. Trigger server guardrails admin change
    const guardRes = await fetch(`${baseUrl}/api/v1/servers/srv_local`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
        "X-Real-IP": "192.0.2.99",
        "User-Agent": "DashboardBrowser/9.0",
      },
      body: JSON.stringify({
        guardrailsEnabled: true,
        blockedPaths: ["/etc/shadow"],
      }),
    });
    assert.equal(guardRes.status, 200);

    // Verify AUTH_ACCESS events (login + 401 + 403)
    const authLogsRes = await fetch(
      `${baseUrl}/api/v1/audit?category=${AuditCategory.AUTH_ACCESS}`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const authLogs = (await authLogsRes.json()) as {
      items: Array<{
        action: string;
        status: string;
        ipAddress: string | null;
        userAgent: string | null;
        requestId: string | null;
      }>;
    };
    const loginEntry = authLogs.items.find((i) => i.action === "auth.setup.admin");
    assert.ok(loginEntry);
    assert.equal(loginEntry.ipAddress, "203.0.113.42");
    assert.equal(loginEntry.userAgent, "PrivateMCP-AuditTest/1.0");
    assert.ok(loginEntry.requestId?.startsWith("req_"));

    const failedEntry = authLogs.items.find((i) => i.action === "mcp.auth.failed");
    assert.ok(failedEntry);
    assert.equal(failedEntry.status, AuditStatus.DENIED);
    assert.equal(failedEntry.ipAddress, "198.51.100.77");
    assert.equal(failedEntry.userAgent, "SuspiciousBot/2.1");

    const deniedEntry = authLogs.items.find((i) => i.action === "mcp.access.denied");
    assert.ok(deniedEntry);
    assert.equal(deniedEntry.ipAddress, "198.51.100.88");
    assert.equal(deniedEntry.userAgent, "LocalMcpClient/1.0");

    // Verify ADMIN_MUTATION events (api_key.created + server.guardrails.updated)
    const adminLogsRes = await fetch(
      `${baseUrl}/api/v1/audit?category=${AuditCategory.ADMIN_MUTATION}`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const adminLogs = (await adminLogsRes.json()) as {
      items: Array<{
        action: string;
        ipAddress: string | null;
        userAgent: string | null;
      }>;
    };
    const keyCreated = adminLogs.items.find((i) => i.action === "api_key.created");
    assert.ok(keyCreated);
    assert.equal(keyCreated.ipAddress, "192.0.2.99");
    assert.equal(keyCreated.userAgent, "DashboardBrowser/9.0");

    const guardUpdated = adminLogs.items.find(
      (i) => i.action === "server.guardrails.updated",
    );
    assert.ok(guardUpdated);

    // Verify TOOL_CALL captured IP & User-Agent
    const toolLogsRes = await fetch(
      `${baseUrl}/api/v1/audit?category=${AuditCategory.TOOL_CALL}&ipAddress=198.51.100.88`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const toolLogs = (await toolLogsRes.json()) as {
      items: Array<{ toolName: string; ipAddress: string; userAgent: string }>;
    };
    assert.ok(toolLogs.items.length >= 1);
    assert.equal(toolLogs.items[0]!.toolName, "list_servers");
    assert.equal(toolLogs.items[0]!.ipAddress, "198.51.100.88");
    assert.equal(toolLogs.items[0]!.userAgent, "LocalMcpClient/1.0");
  });

  it("redacts sensitive secrets, supports search & stats, and exports JSON & CSV safely", async () => {
    const entry = AuditService.record({
      category: AuditCategory.ADMIN_MUTATION,
      action: "secret.redaction.test",
      toolName: "secret.redaction.test",
      status: AuditStatus.SUCCESS,
      args: {
        password: "super-secret-password",
        nested: {
          authSecret: "top-secret-token",
          note: "leaked pmcp_k_abcdefghijklmnop and Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        },
        formulaTest: "=CMD|' /C calc'!A0",
      },
      outputPreview: "token=amcp_at_1234567890abcdef",
      ipAddress: "198.51.100.123",
      userAgent: "RedactionAgent/1.0",
    });

    assert.ok(!entry.argsJson.includes("super-secret-password"));
    assert.ok(!entry.argsJson.includes("top-secret-token"));
    assert.ok(!entry.argsJson.includes("pmcp_k_abcdefgh"));
    assert.ok(entry.argsJson.includes("[REDACTED]"));
    assert.ok(!entry.outputPreview?.includes("amcp_at_1234567890"));
    assert.ok(entry.outputPreview?.includes("[REDACTED]"));

    // Search by IP / User-Agent
    const searchRes = await fetch(
      `${baseUrl}/api/v1/audit?search=RedactionAgent`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const searchData = (await searchRes.json()) as { items: Array<{ id: string }> };
    assert.ok(searchData.items.some((i) => i.id === entry.id));

    // Stats include category breakdown
    const statsRes = await fetch(`${baseUrl}/api/v1/audit/stats`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    const stats = (await statsRes.json()) as {
      toolCalls: number;
      authEvents: number;
      adminMutations: number;
    };
    assert.ok(stats.toolCalls >= 1);
    assert.ok(stats.authEvents >= 3);
    assert.ok(stats.adminMutations >= 3);

    // Export JSON
    const jsonExp = await fetch(`${baseUrl}/api/v1/audit/export?format=json`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(jsonExp.status, 200);
    assert.match(jsonExp.headers.get("content-type") ?? "", /application\/json/);
    const exportedJson = (await jsonExp.json()) as { count: number; items: unknown[] };
    assert.ok(exportedJson.count >= 5);

    // Export CSV
    const csvExp = await fetch(`${baseUrl}/api/v1/audit/export?format=csv`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(csvExp.status, 200);
    assert.match(csvExp.headers.get("content-type") ?? "", /text\/csv/);
    const csvText = await csvExp.text();
    assert.ok(csvText.startsWith("id,timestamp_iso,category,action,status,auth_type"));
    assert.ok(csvText.includes("198.51.100.123"));
    assert.ok(csvText.includes("RedactionAgent/1.0"));
  });

  it("enforces per-credential MCP rate limits (429) and logs mcp.rate_limited to audit", async () => {
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "RateLimit Test Key",
        scopes: ["mcp:read"],
        allowedServerIds: ["srv_local"],
        endpointSlug: "server-ops",
      }),
    });
    const { secret } = (await keyRes.json()) as { secret: string };

    // First 4 calls succeed (MCP_RATE_LIMIT_PER_MIN=4)
    for (let i = 1; i <= 4; i++) {
      const okRes = await fetch(`${baseUrl}/mcp/server-ops`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${secret}`,
          "X-Forwarded-For": "203.0.113.200",
          "User-Agent": "LoopingClient/1.0",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: i, method: "tools/list" }),
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get("x-ratelimit-limit"), "4");
    }

    // 5th call hits 429 Too Many Requests
    const blocked = await fetch(`${baseUrl}/mcp/server-ops`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
        "X-Forwarded-For": "203.0.113.200",
        "User-Agent": "LoopingClient/1.0",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/list" }),
    });
    assert.equal(blocked.status, 429);
    assert.ok(blocked.headers.get("retry-after"));

    // Verify mcp.rate_limited was recorded in Audit Logs with IP & User-Agent
    const rlAudit = await fetch(
      `${baseUrl}/api/v1/audit?action=mcp.rate_limited`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const rlData = (await rlAudit.json()) as {
      items: Array<{
        action: string;
        status: string;
        ipAddress: string | null;
        userAgent: string | null;
        endpointSlug: string | null;
      }>;
    };
    assert.ok(rlData.items.length >= 1);
    assert.equal(rlData.items[0]!.status, AuditStatus.DENIED);
    assert.equal(rlData.items[0]!.ipAddress, "203.0.113.200");
    assert.equal(rlData.items[0]!.userAgent, "LoopingClient/1.0");
    assert.equal(rlData.items[0]!.endpointSlug, "server-ops");
  });

  it("auto-resolves userName from userId, logs failed provider.synced as error with latency, and ensures remote SFTP parent dirs", async () => {
    // 1. Fetch current admin user ID and record an auth event without explicit userName
    const meRes = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    const me = (await meRes.json()) as { user: { id: string; name: string } };

    const refreshed = AuditService.recordAuthEvent({
      action: "oauth.token.refreshed",
      status: AuditStatus.SUCCESS,
      userId: me.user.id,
      clientId: "cli_test",
      clientName: "Test Client",
    });
    assert.equal(refreshed.userName, me.user.name);

    // 2. Create an unreachable upstream provider and trigger sync -> must log status="error" + errorMessage
    const createProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "dead-upstream",
        name: "Dead Upstream",
        kind: "upstream_http",
        transport: "streamable_http",
        url: "http://127.0.0.1:1/mcp",
        allowPrivateNetwork: true,
        timeoutMs: 2000,
      }),
    });
    assert.equal(createProvRes.status, 201);
    const createdProv = (await createProvRes.json()) as { id: string };

    const syncRes = await fetch(
      `${baseUrl}/api/v1/providers/${createdProv.id}/sync`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(syncRes.status, 200);
    const syncBody = (await syncRes.json()) as { ok: boolean; error?: string };
    assert.equal(syncBody.ok, false);

    const syncAuditRes = await fetch(
      `${baseUrl}/api/v1/audit?action=provider.synced&providerId=dead-upstream`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    const syncAudit = (await syncAuditRes.json()) as {
      items: Array<{
        status: string;
        errorMessage: string | null;
        durationMs: number;
      }>;
    };
    assert.ok(syncAudit.items.length >= 1);
    assert.equal(syncAudit.items[0]!.status, AuditStatus.ERROR);
    assert.ok(syncAudit.items[0]!.errorMessage);
    assert.ok(syncAudit.items[0]!.durationMs >= 0);

    // 3. ensureSftpDir recursively creates missing parent directories and rejects non-directory conflicts
    const existingDirs = new Set<string>(["/tmp"]);
    const existingFiles = new Set<string>(["/tmp/not-a-dir"]);
    const createdDirs: string[] = [];

    const mockSftp = {
      stat(
        p: string,
        cb: (err: Error | null, stats?: { isDirectory: () => boolean }) => void,
      ) {
        if (existingDirs.has(p)) {
          cb(null, { isDirectory: () => true });
        } else if (existingFiles.has(p)) {
          cb(null, { isDirectory: () => false });
        } else {
          cb(new Error("No such file"));
        }
      },
      mkdir(p: string, cb: (err?: Error | null) => void) {
        existingDirs.add(p);
        createdDirs.push(p);
        cb(null);
      },
    };

    await ensureSftpDir(mockSftp as never, "/tmp/sftp-probe/nested/dir");
    assert.deepEqual(createdDirs, [
      "/tmp/sftp-probe",
      "/tmp/sftp-probe/nested",
      "/tmp/sftp-probe/nested/dir",
    ]);

    // Second call is a no-op
    await ensureSftpDir(mockSftp as never, "/tmp/sftp-probe/nested/dir");
    assert.equal(createdDirs.length, 3);

    // Regular file conflict throws clearly
    await assert.rejects(
      ensureSftpDir(mockSftp as never, "/tmp/not-a-dir/child"),
      /not a directory/,
    );
  });
});
