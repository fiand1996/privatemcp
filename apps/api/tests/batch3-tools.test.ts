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
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let mcpToken: string;
let dashToken: string;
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

describe("Batch 3 Guardrails, Auto-Backup Rollback, Transfer & MCP Prompts", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "privatemcp-batch3-"));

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
        username: "batch3admin",
        email: "batch3@local.test",
        name: "Batch3 Admin",
        password: "Batch3Password#1",
      }),
    });
    dashToken = ((await loginRes.json()) as { token: string }).token;

    // Configure strict guardrails on srv_local scoped to tempDir + custom blocked command
    const patchRes = await fetch(`${baseUrl}/api/v1/servers/srv_local`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${dashToken}`,
      },
      body: JSON.stringify({
        guardrailsEnabled: true,
        allowedPaths: [tempDir],
        blockedCommands: ["^forbidden_cmd\\b"],
      }),
    });
    assert.equal(patchRes.status, 200);

    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Batch3Agent",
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

  it("blocks dangerous paths, traversal, and destructive/custom commands via PolicyService", async () => {
    const blockedShadow = await mcpCall("/mcp", "tools/call", {
      name: "read_file",
      arguments: { server_id: "srv_local", path: `${tempDir}/../../etc/shadow` },
    });
    assert.equal(blockedShadow.result?.isError, true);
    assert.match(blockedShadow.result.content[0].text, /server guardrail/);

    const outsideAllowlist = await mcpCall("/mcp", "tools/call", {
      name: "read_file",
      arguments: { server_id: "srv_local", path: "/etc/hostname" },
    });
    assert.equal(outsideAllowlist.result?.isError, true);
    assert.match(outsideAllowlist.result.content[0].text, /outside allowed paths/);

    const blockedRm = await mcpCall("/mcp", "tools/call", {
      name: "exec_command",
      arguments: { server_id: "srv_local", command: "rm -rf /" },
    });
    assert.equal(blockedRm.result?.isError, true);
    assert.match(blockedRm.result.content[0].text, /recursive root deletion/);

    const blockedCustom = await mcpCall("/mcp", "tools/call", {
      name: "exec_command",
      arguments: { server_id: "srv_local", command: "forbidden_cmd --now" },
    });
    assert.equal(blockedCustom.result?.isError, true);
    assert.match(blockedCustom.result.content[0].text, /custom blocked pattern/);
  });

  it("snapshots files before edit_file and restores them cleanly via rollback_file", async () => {
    const cfgPath = path.join(tempDir, "service.conf");
    await fs.writeFile(cfgPath, "port=3000\nmode=safe\n", "utf8");

    const editOut = await mcpCall("/mcp", "tools/call", {
      name: "edit_file",
      arguments: {
        server_id: "srv_local",
        path: cfgPath,
        old_text: "port=3000",
        new_text: "port=9999",
      },
    });
    assert.equal(Boolean(editOut.result?.isError), false);
    const editData = JSON.parse(editOut.result.content[0].text) as {
      revisionId: string;
    };
    assert.ok(editData.revisionId?.startsWith("rev_"));
    assert.equal(await fs.readFile(cfgPath, "utf8"), "port=9999\nmode=safe\n");

    // Rollback to snapshot
    const rbOut = await mcpCall("/mcp", "tools/call", {
      name: "rollback_file",
      arguments: {
        server_id: "srv_local",
        revision_id: editData.revisionId,
      },
    });
    assert.equal(Boolean(rbOut.result?.isError), false);
    assert.equal(await fs.readFile(cfgPath, "utf8"), "port=3000\nmode=safe\n");
  });

  it("transfers binary files via transfer_file and lists built-in MCP prompts", async () => {
    const srcPath = path.join(tempDir, "payload.bin");
    const dstPath = path.join(tempDir, "copied.bin");
    const rawBytes = crypto.randomBytes(4096);
    await fs.writeFile(srcPath, rawBytes);

    const xferOut = await mcpCall("/mcp", "tools/call", {
      name: "transfer_file",
      arguments: {
        source_server_id: "srv_local",
        source_path: srcPath,
        target_server_id: "srv_local",
        target_path: dstPath,
      },
    });
    assert.equal(Boolean(xferOut.result?.isError), false);
    const copied = await fs.readFile(dstPath);
    assert.deepEqual(copied, rawBytes);

    // Prompts list
    const promptsOut = await mcpCall("/mcp", "prompts/list", {});
    const names = promptsOut.result.prompts.map((p: { name: string }) => p.name);
    assert.ok(names.includes("server_health_audit"));
    assert.ok(names.includes("diagnose_disk_full"));
    assert.ok(names.includes("inspect_service_incident"));
  });
});
