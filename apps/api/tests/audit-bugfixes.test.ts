import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { eq } from "drizzle-orm";
import {
  McpScope,
  ServerAuthType,
  ServerDriver,
  SseEventType,
  UserRole,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.ENABLE_STDIO_PROVIDERS = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-audit-bugfixes-jwt-secret-1234567890123456";
process.env.ENCRYPTION_KEY = "test-audit-bugfixes-enc-key-1234567890123456";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { users } = await import("../src/features/auth/schema/auth.schema.js");
const {
  oauthAuthCodes,
  oauthClients,
  oauthConsentRequests,
  oauthTokens,
} = await import("../src/features/oauth/schema/oauth.schema.js");
const { fileRevisions } = await import(
  "../src/features/servers/schema/servers.schema.js"
);
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { JobsService } = await import(
  "../src/features/jobs/service/jobs.service.js"
);
const { OAuthService } = await import(
  "../src/features/oauth/service/oauth.service.js"
);
const { RevisionsService } = await import(
  "../src/features/servers/service/revisions.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { SshServerDriver } = await import(
  "../src/features/servers/drivers/ssh.driver.js"
);
const { stdioProviderPool } = await import(
  "../src/features/providers/drivers/stdio-pool.driver.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let tempDir: string;
let adminUserId: string;
let adminToken: string;
let operatorUserId: string;
let operatorToken: string;
let viewerToken: string;
let localServerId: string;

async function mcpRpc(
  apiKey: string,
  method: string,
  params: Record<string, unknown>,
) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await res.text();
  const dataLine = text.split("\n").find((l) => l.startsWith("data: "));
  return {
    status: res.status,
    body: dataLine ? JSON.parse(dataLine.slice(6)) : JSON.parse(text),
  };
}

function openSseCollector(token: string) {
  const events: Array<{ event: string; data: string }> = [];
  let buffer = "";
  let req: http.ClientRequest | null = null;

  const ready = new Promise<void>((resolve, reject) => {
    const parsed = new URL(`${baseUrl}/api/v1/events/stream`);
    req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname,
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "text/event-stream",
        },
      },
      (res) => {
        if (res.statusCode !== 200) {
          reject(new Error(`SSE failed with HTTP ${res.statusCode}`));
          return;
        }
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          buffer += chunk;
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";
          for (const frame of frames) {
            if (!frame.trim() || frame.startsWith(":")) continue;
            let eventName = "message";
            let data = "";
            for (const line of frame.split("\n")) {
              if (line.startsWith("event:")) eventName = line.slice(6).trim();
              if (line.startsWith("data:")) data += line.slice(5).trim();
            }
            events.push({ event: eventName, data });
            if (eventName === SseEventType.CONNECTED) {
              resolve();
            }
          }
        });
      },
    );
    req.on("error", reject);
    req.end();
  });

  return {
    ready,
    events,
    close: () => {
      req?.destroy();
    },
  };
}

describe("Audit Bugfixes Regression Suite", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();
    localServerId = ServersService.list()[0]!.id;
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "privatemcp-bugfix-"));

    server = http.createServer(app);
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("bind failed");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "bugfixadmin",
        email: "bugfixadmin@example.test",
        name: "Bugfix Admin",
        password: "BugfixAdminPassword#1",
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
    operatorUserId = "usr_bugfix_operator";
    db.insert(users)
      .values([
        {
          id: operatorUserId,
          sub: "local:bugfixoperator",
          username: "bugfixoperator",
          email: "op@example.test",
          passwordHash: null,
          name: "Bugfix Operator",
          picture: null,
          role: UserRole.OPERATOR,
          provider: "local",
          tokenVersion: 0,
          createdAt: now,
          lastLoginAt: now,
        },
        {
          id: "usr_bugfix_viewer",
          sub: "local:bugfixviewer",
          username: "bugfixviewer",
          email: "viewer@example.test",
          passwordHash: null,
          name: "Bugfix Viewer",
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
        sub: "local:bugfixoperator",
        username: "bugfixoperator",
        email: "op@example.test",
        name: "Bugfix Operator",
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
        id: "usr_bugfix_viewer",
        sub: "local:bugfixviewer",
        username: "bugfixviewer",
        email: "viewer@example.test",
        name: "Bugfix Viewer",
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
    await stdioProviderPool.shutdownAll();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  });

  it("search_files finds matches when path points directly to a single file (Local & SSH -rnH)", async () => {
    const filePath = path.join(tempDir, "single-target.txt");
    await fs.writeFile(
      filePath,
      "alpha line\nneedle_match_here\nkey:val:needle_match_here\n",
      "utf8",
    );

    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Search File Key",
        scopes: [McpScope.READ],
        allowedServerIds: [localServerId],
        allowedModules: ["server-ops"],
        readonlyOnly: false,
      }),
    });
    const { secret: apiKey } = (await keyRes.json()) as { secret: string };

    // 1. Direct single-file path search via MCP search_files
    const singleRes = await mcpRpc(apiKey, "tools/call", {
      name: "search_files",
      arguments: {
        server_id: localServerId,
        path: filePath,
        pattern: "needle_match_here",
      },
    });
    assert.equal(singleRes.status, 200);
    const singleRpcResult = (
      singleRes.body as {
        result: {
          isError?: boolean;
          structuredContent?: {
            matches: Array<{ file: string; line: number; text: string }>;
            truncated: boolean;
          };
          content: Array<{ text: string }>;
        };
      }
    ).result;
    assert.notEqual(singleRpcResult.isError, true, singleRpcResult.content[0]?.text);
    const singlePayload =
      singleRpcResult.structuredContent ??
      (JSON.parse(singleRpcResult.content[0]!.text) as {
        matches: Array<{ file: string; line: number; text: string }>;
        truncated: boolean;
      });
    assert.equal(singlePayload.truncated, false);
    assert.equal(singlePayload.matches.length, 2);
    assert.equal(singlePayload.matches[0]?.file, filePath);
    assert.equal(singlePayload.matches[0]?.line, 2);
    assert.equal(singlePayload.matches[0]?.text, "needle_match_here");
    assert.equal(singlePayload.matches[1]?.file, filePath);
    assert.equal(singlePayload.matches[1]?.line, 3);
    assert.equal(singlePayload.matches[1]?.text, "key:val:needle_match_here");

    // 2. Directory search still returns identical matches
    const dirRes = await mcpRpc(apiKey, "tools/call", {
      name: "search_files",
      arguments: {
        server_id: localServerId,
        path: tempDir,
        pattern: "needle_match_here",
      },
    });
    assert.equal(dirRes.status, 200);
    const dirRpcResult = (
      dirRes.body as {
        result: {
          isError?: boolean;
          structuredContent?: {
            matches: Array<{ file: string; line: number; text: string }>;
          };
          content: Array<{ text: string }>;
        };
      }
    ).result;
    assert.notEqual(dirRpcResult.isError, true, dirRpcResult.content[0]?.text);
    const dirPayload =
      dirRpcResult.structuredContent ??
      (JSON.parse(dirRpcResult.content[0]!.text) as {
        matches: Array<{ file: string; line: number; text: string }>;
      });
    assert.equal(dirPayload.matches.length, 2);
    assert.equal(dirPayload.matches[0]?.file, filePath);

    // 3. SSH driver passes -rnH so single-file grep includes filename prefix
    const sshDriver = new SshServerDriver({
      host: "127.0.0.1",
      port: 22,
      username: "ops",
      authType: ServerAuthType.NONE,
    });
    let capturedCmd = "";
    sshDriver.exec = async (command: string) => {
      capturedCmd = command;
      return {
        stdout: `${filePath}:2:needle_match_here\n`,
        stderr: "",
        exitCode: 0,
        durationMs: 1,
      };
    };
    const sshRes = await sshDriver.searchFiles({
      path: filePath,
      pattern: "needle_match_here",
    });
    assert.match(capturedCmd, /\bgrep\s+-rnH\b/);
    assert.equal(sshRes.matches.length, 1);
    assert.equal(sshRes.matches[0]?.file, filePath);
    assert.equal(sshRes.matches[0]?.line, 2);
  });

  it("scopes JOB_UPDATED SSE events strictly to job owner and admins (no cross-user leak to viewers/other operators)", async () => {
    const adminSse = openSseCollector(adminToken);
    const operatorSse = openSseCollector(operatorToken);
    const viewerSse = openSseCollector(viewerToken);
    await Promise.all([adminSse.ready, operatorSse.ready, viewerSse.ready]);

    try {
      const adminJob = JobsService.startJob({
        serverId: localServerId,
        command: "echo admin-secret-cmd-123",
        userId: adminUserId,
        userName: "Bugfix Admin",
        clientId: "test",
        clientName: "Test",
      });

      const opJob = JobsService.startJob({
        serverId: localServerId,
        command: "echo operator-cmd-456",
        userId: operatorUserId,
        userName: "Bugfix Operator",
        clientId: "test",
        clientName: "Test",
      });

      // Poll until both expected SSE job events arrive for ADMIN & OPERATOR
      const deadline = Date.now() + 3_000;
      while (Date.now() < deadline) {
        const adminGotBoth =
          adminSse.events.some(
            (e) =>
              e.event === SseEventType.JOB_UPDATED &&
              e.data.includes(adminJob.id),
          ) &&
          adminSse.events.some(
            (e) =>
              e.event === SseEventType.JOB_UPDATED && e.data.includes(opJob.id),
          );
        const opGotOwn = operatorSse.events.some(
          (e) =>
            e.event === SseEventType.JOB_UPDATED && e.data.includes(opJob.id),
        );
        if (adminGotBoth && opGotOwn) break;
        await new Promise((r) => setTimeout(r, 30));
      }
      // Small grace period to ensure no delayed leaked frame reaches viewer/operator
      await new Promise((r) => setTimeout(r, 80));

      const adminJobEvents = adminSse.events.filter(
        (e) => e.event === SseEventType.JOB_UPDATED,
      );
      const opJobEvents = operatorSse.events.filter(
        (e) => e.event === SseEventType.JOB_UPDATED,
      );
      const viewerJobEvents = viewerSse.events.filter(
        (e) => e.event === SseEventType.JOB_UPDATED,
      );

      // ADMIN receives both jobs
      assert.ok(adminJobEvents.some((e) => e.data.includes(adminJob.id)));
      assert.ok(adminJobEvents.some((e) => e.data.includes(opJob.id)));

      // OPERATOR receives ONLY their own job, NEVER admin's command
      assert.ok(opJobEvents.some((e) => e.data.includes(opJob.id)));
      assert.equal(
        opJobEvents.some(
          (e) =>
            e.data.includes(adminJob.id) ||
            e.data.includes("admin-secret-cmd-123"),
        ),
        false,
      );

      // VIEWER receives ZERO JOB_UPDATED events from admin/operator
      assert.equal(viewerJobEvents.length, 0);
    } finally {
      adminSse.close();
      operatorSse.close();
      viewerSse.close();
    }
  });

  it("cancels in-flight stdio pool spawns cleanly when evicted during initialization", async () => {
    const slowStdioScript = path.join(tempDir, "slow-stdio.mjs");
    const sdkServerMcpPath = path.resolve(
      process.cwd(),
      "node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js",
    );
    const sdkServerStdioPath = path.resolve(
      process.cwd(),
      "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js",
    );
    await fs.writeFile(
      slowStdioScript,
      `
import { McpServer } from ${JSON.stringify(sdkServerMcpPath)};
import { StdioServerTransport } from ${JSON.stringify(sdkServerStdioPath)};
await new Promise((r) => setTimeout(r, 600));
const server = new McpServer({ name: "slow-stdio", version: "1.0.0" });
const transport = new StdioServerTransport();
await server.connect(transport);
`,
      "utf8",
    );

    const providerId = "prv_slow_stdio_race";
    const discoverPromise = stdioProviderPool.discoverTools({
      providerId,
      command: process.execPath,
      args: [slowStdioScript],
      env: {},
      timeoutMs: 5_000,
      idleTimeoutMs: 60_000,
    });

    // Evict while the child process is still initializing
    await new Promise((r) => setTimeout(r, 40));
    await stdioProviderPool.evict(providerId);

    await assert.rejects(
      () => discoverPromise,
      /cancelled while initializing/i,
    );
    assert.equal(stdioProviderPool.hasSession(providerId), false);
    assert.equal(stdioProviderPool.listActiveSessions().length, 0);
  });

  it("counts refreshable OAuth sessions as active and cleans up pending auth codes/consents on deleteClient", () => {
    const now = Date.now();
    const client = OAuthService.registerClient({
      client_name: "Delete Test Client",
      redirect_uris: ["http://127.0.0.1:9999/cb"],
    });

    db.insert(oauthConsentRequests)
      .values({
        id: "con_delete_test",
        clientId: client.client_id,
        redirectUri: "http://127.0.0.1:9999/cb",
        scope: "mcp:read",
        codeChallenge: "challenge_xyz",
        codeChallengeMethod: "S256",
        expiresAt: now + 600_000,
        createdAt: now,
      })
      .run();

    db.insert(oauthAuthCodes)
      .values({
        codeHash: crypto.createHash("sha256").update("pending-code-1").digest("hex"),
        clientId: client.client_id,
        userId: adminUserId,
        redirectUri: "http://127.0.0.1:9999/cb",
        scope: "mcp:read",
        allowedServerIdsJson: "[]",
        codeChallenge: "challenge_xyz",
        codeChallengeMethod: "S256",
        expiresAt: now + 300_000,
        createdAt: now,
      })
      .run();

    // Access token expired 10s ago, but refresh token is still valid for 24h
    db.insert(oauthTokens)
      .values({
        id: "tok_refreshable_test",
        accessTokenHash: crypto.createHash("sha256").update("at_exp").digest("hex"),
        refreshTokenHash: crypto.createHash("sha256").update("rt_live").digest("hex"),
        clientId: client.client_id,
        userId: adminUserId,
        scope: "mcp:read",
        allowedServerIdsJson: "[]",
        resource: `${baseUrl}/mcp`,
        expiresAt: now - 10_000,
        refreshExpiresAt: now + 86_400_000,
        revokedAt: null,
        createdAt: now - 3_610_000,
      })
      .run();

    assert.equal(OAuthService.countActiveTokens(), 1);

    OAuthService.deleteClient(client.client_id);

    assert.equal(OAuthService.countActiveTokens(), 0);
    assert.equal(
      db
        .select()
        .from(oauthClients)
        .where(eq(oauthClients.clientId, client.client_id))
        .all().length,
      0,
    );
    assert.equal(
      db
        .select()
        .from(oauthAuthCodes)
        .where(eq(oauthAuthCodes.clientId, client.client_id))
        .all().length,
      0,
    );
    assert.equal(
      db
        .select()
        .from(oauthConsentRequests)
        .where(eq(oauthConsentRequests.clientId, client.client_id))
        .all().length,
      0,
    );
  });

  it("removes orphaned file_revisions and broadcasts SERVER_STATUS_UPDATED when a server is deleted", async () => {
    const adminSse = openSseCollector(adminToken);
    await adminSse.ready;

    try {
      const created = ServersService.create({
        name: "Temp Delete Server",
        driver: ServerDriver.SSH,
        host: "10.0.0.99",
        port: 22,
        username: "ops",
        authType: ServerAuthType.NONE,
        guardrailsEnabled: true,
        allowedPaths: [],
        blockedPaths: [],
        blockedCommands: [],
        tags: [],
        enabled: true,
      });

      RevisionsService.createSnapshot({
        serverId: created.id,
        path: "/etc/demo.conf",
        previousContent: "old-content",
        operation: "edit_file",
        userId: adminUserId,
        userName: "Bugfix Admin",
      });
      assert.equal(
        db
          .select()
          .from(fileRevisions)
          .where(eq(fileRevisions.serverId, created.id))
          .all().length,
        1,
      );

      ServersService.remove(created.id);

      assert.equal(
        db
          .select()
          .from(fileRevisions)
          .where(eq(fileRevisions.serverId, created.id))
          .all().length,
        0,
      );

      const deadline = Date.now() + 3_000;
      while (Date.now() < deadline) {
        if (
          adminSse.events.some(
            (e) =>
              e.event === SseEventType.SERVER_STATUS_UPDATED &&
              e.data.includes(created.id) &&
              e.data.includes("deleted"),
          )
        ) {
          break;
        }
        await new Promise((r) => setTimeout(r, 30));
      }
      const serverEvents = adminSse.events.filter(
        (e) => e.event === SseEventType.SERVER_STATUS_UPDATED,
      );
      assert.ok(
        serverEvents.some(
          (e) => e.data.includes(created.id) && e.data.includes("deleted"),
        ),
      );
    } finally {
      adminSse.close();
    }
  });
});
