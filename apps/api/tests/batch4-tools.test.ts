import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { runMigrations } = await import("../src/common/db/index.js");
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { RevisionsService } = await import(
  "../src/features/servers/service/revisions.service.js"
);
const { parseSystemdListOutput } = await import(
  "../src/features/mcp/service/mcp.service.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let mcpToken: string;
let tempDir: string;

async function mcpCall(
  endpoint: string,
  method: string,
  params: Record<string, unknown>,
  id = 1,
) {
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${mcpToken}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await res.text();
  const dataLine = text.split("\n").find((l) => l.startsWith("data: "));
  return dataLine ? JSON.parse(dataLine.slice(6)) : text;
}

describe("Batch 4 File Ops, Permissions, Structured Systemd, Compose & Retention", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "privatemcp-batch4-"));

    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const loginRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "batch4admin",
        email: "batch4@local.test",
        name: "Batch4 Admin",
        password: "Batch4Password#1",
      }),
    });
    const { token: dashToken } = (await loginRes.json()) as { token: string };

    // Add sudo block to verify systemd_manage use_sudo respects PolicyService
    await fetch(`${baseUrl}/api/v1/servers/srv_local`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${dashToken}`,
      },
      body: JSON.stringify({
        guardrailsEnabled: true,
        allowedPaths: [tempDir],
        blockedCommands: ["^sudo\\b"],
      }),
    });

    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Batch4Agent",
          redirect_uris: ["http://127.0.0.1:9999/cb"],
        }),
      })
    ).json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9999/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&scope=mcp:read+mcp:write+mcp:exec`,
      { redirect: "manual" },
    );
    const consentId = new URL(authRes.headers.get("location")!, baseUrl).searchParams.get("id");
    const decision = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${dashToken}`,
        },
        body: JSON.stringify({
          consentId,
          approved: true,
          scopes: ["mcp:read", "mcp:write", "mcp:exec"],
          allowedServerIds: ["srv_local"],
        }),
      })
    ).json()) as { redirectTo: string };
    const code = new URL(decision.redirectTo).searchParams.get("code")!;

    const tok = (await (
      await fetch(`${baseUrl}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: "http://127.0.0.1:9999/cb",
          client_id: cli.client_id,
          code_verifier: verifier,
        }),
      })
    ).json()) as { access_token: string };
    mcpToken = tok.access_token;
  });

  after(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("list_dir includes octal permissions, move_file renames cleanly, and delete_file supports rollback", async () => {
    const fileA = path.join(tempDir, "alpha.txt");
    const fileB = path.join(tempDir, "beta.txt");
    await fs.writeFile(fileA, "original-content-123\n", "utf8");
    await fs.chmod(fileA, 0o640);

    // 1. list_dir returns permissions
    const dirOut = await mcpCall("/mcp", "tools/call", {
      name: "list_dir",
      arguments: { server_id: "srv_local", path: tempDir },
    });
    const entries = JSON.parse(dirOut.result.content[0].text) as Array<{
      name: string;
      permissions?: string;
    }>;
    const alpha = entries.find((e) => e.name === "alpha.txt");
    assert.ok(alpha);
    assert.equal(alpha.permissions, "0640");

    // 2. move_file alpha -> beta
    const mvOut = await mcpCall("/mcp", "tools/call", {
      name: "move_file",
      arguments: {
        server_id: "srv_local",
        source_path: fileA,
        target_path: fileB,
      },
    });
    assert.equal(Boolean(mvOut.result?.isError), false);
    assert.equal(await fs.readFile(fileB, "utf8"), "original-content-123\n");

    // 3. delete_file snapshots content & deletes beta, then rollback_file restores it!
    const delOut = await mcpCall("/mcp", "tools/call", {
      name: "delete_file",
      arguments: { server_id: "srv_local", path: fileB },
    });
    assert.equal(Boolean(delOut.result?.isError), false);
    const delData = JSON.parse(delOut.result.content[0].text) as {
      revisionId: string;
    };
    assert.ok(delData.revisionId?.startsWith("rev_"));
    await assert.rejects(() => fs.access(fileB));

    const rbOut = await mcpCall("/mcp", "tools/call", {
      name: "rollback_file",
      arguments: { server_id: "srv_local", revision_id: delData.revisionId },
    });
    assert.equal(Boolean(rbOut.result?.isError), false);
    assert.equal(await fs.readFile(fileB, "utf8"), "original-content-123\n");
  });

  it("parses systemd list output into structured JSON with state & pattern filters and enforces sudo guardrail", async () => {
    const sample = [
      "  caddy.service   loaded active running Caddy web server",
      "● broken.service  loaded failed failed  Broken background daemon",
      "  docker.service  loaded active running Docker Application Container Engine",
      "  cron.service    loaded active exited  Regular background program processing",
    ].join("\n");

    const failedOnly = parseSystemdListOutput(sample, { state: "failed" });
    assert.equal(failedOnly.total, 4);
    assert.equal(failedOnly.matched, 1);
    assert.equal(failedOnly.units[0].unit, "broken.service");

    const dockerMatch = parseSystemdListOutput(sample, { pattern: "*docker*" });
    assert.equal(dockerMatch.matched, 1);
    assert.equal(dockerMatch.units[0].unit, "docker.service");

    // use_sudo must be blocked when server guardrails block ^sudo
    const blockedSudo = await mcpCall("/mcp", "tools/call", {
      name: "systemd_manage",
      arguments: {
        server_id: "srv_local",
        action: "restart",
        unit: "caddy.service",
        use_sudo: true,
      },
    });
    assert.equal(blockedSudo.result?.isError, true);
    assert.match(blockedSudo.result.content[0].text, /custom blocked pattern/);
  });

  it("validates docker_compose project_dir guardrails and enforces per-file revision retention", async () => {
    const blockedCompose = await mcpCall("/mcp", "tools/call", {
      name: "docker_compose",
      arguments: {
        server_id: "srv_local",
        project_dir: "/etc/caddy",
        action: "ps",
      },
    });
    assert.equal(blockedCompose.result?.isError, true);
    assert.match(blockedCompose.result.content[0].text, /outside allowed paths/);

    // Verify per-file revision retention caps cleanly (max 20 per file)
    const testPath = path.join(tempDir, "retention.conf");
    for (let i = 0; i < 25; i++) {
      RevisionsService.createSnapshot({
        serverId: "srv_local",
        path: testPath,
        previousContent: `version=${i}`,
        operation: "edit_file",
      });
    }
    const remaining = RevisionsService.list("srv_local", testPath, 50);
    assert.equal(remaining.length, 20);
  });
});
