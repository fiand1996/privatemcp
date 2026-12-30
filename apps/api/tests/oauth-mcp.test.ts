import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { runMigrations } = await import("../src/common/db/index.js");
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;

describe("MCP OAuth 2.1 + Multi-Server Gateway", () => {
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
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("returns 401 with RFC 9728 WWW-Authenticate header on unauthenticated /mcp", async () => {
    const res = await fetch(`${baseUrl}/mcp`, { method: "POST" });
    assert.equal(res.status, 401);
    const wwwAuth = res.headers.get("www-authenticate") ?? "";
    assert.match(wwwAuth, /resource_metadata=/);
    assert.match(wwwAuth, /oauth-protected-resource/);
  });

  it("completes full OAuth 2.1 DCR + PKCE S256 + Consent + MCP tool execution flow", async () => {
    // 1. Dynamic Client Registration (RFC 7591)
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "TestAgent",
        redirect_uris: ["http://127.0.0.1:9999/callback"],
      }),
    });
    assert.equal(regRes.status, 201);
    const cli = (await regRes.json()) as { client_id: string };
    assert.ok(cli.client_id.startsWith("mcp_cli_"));

    // 2. Authorization Request with PKCE S256
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9999/callback")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&scope=mcp:read+mcp:exec&state=st1`,
      { redirect: "manual" },
    );
    assert.equal(authRes.status, 302);
    const location = authRes.headers.get("location") ?? "";
    const consentId = new URL(location, baseUrl).searchParams.get("id");
    assert.ok(consentId);

    // 3. Admin Setup + Consent Approval scoped to srv_local
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "testadmin",
        email: "test@local.test",
        name: "Test Admin",
        password: "TestAdminPassword#1",
      }),
    });
    assert.equal(loginRes.status, 201);
    const { token: dashToken } = (await loginRes.json()) as { token: string };

    const decisionRes = await fetch(`${baseUrl}/api/v1/oauth/consent/decision`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${dashToken}`,
      },
      body: JSON.stringify({
        consentId,
        approved: true,
        scopes: ["mcp:read", "mcp:exec"],
        allowedServerIds: ["srv_local"],
      }),
    });
    assert.equal(decisionRes.status, 200);
    const { redirectTo } = (await decisionRes.json()) as { redirectTo: string };
    const code = new URL(redirectTo).searchParams.get("code");
    assert.ok(code);

    // 4. Token Exchange with PKCE verifier
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/callback",
        client_id: cli.client_id,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tok = (await tokRes.json()) as { access_token: string; token_type: string };
    assert.equal(tok.token_type, "Bearer");

    // 5. MCP token MUST NOT access Dashboard API
    const dashBlocked = await fetch(`${baseUrl}/api/v1/servers`, {
      headers: { Authorization: `Bearer ${tok.access_token}` },
    });
    assert.equal(dashBlocked.status, 401);

    // 6. Call MCP list_servers over Streamable HTTP
    const mcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${tok.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "list_servers", arguments: {} },
      }),
    });
    assert.equal(mcpRes.status, 200);
    const bodyText = await mcpRes.text();
    assert.match(bodyText, /srv_local/);

    // 7. Dashboard summary exposes full MCP tools catalog
    const summaryRes = await fetch(`${baseUrl}/api/v1/dashboard/summary`, {
      headers: { Authorization: `Bearer ${dashToken}` },
    });
    assert.equal(summaryRes.status, 200);
    const summary = (await summaryRes.json()) as {
      tools: Array<{ name: string; readonlyAvailable: boolean }>;
    };
    assert.equal(summary.tools.length, 19);
    assert.ok(summary.tools.some((t) => t.name === "exec_command" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "docker_compose" && t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "delete_file" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "move_file" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "rollback_file" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "transfer_file" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "exec_async" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "get_job_status" && t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "systemd_manage" && t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "docker_manage" && t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "edit_file" && !t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "search_files" && t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "find_files" && t.readonlyAvailable));
    assert.ok(summary.tools.some((t) => t.name === "list_servers" && t.readonlyAvailable));
  });
});
