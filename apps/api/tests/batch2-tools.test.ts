import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { JobStatus } from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.APP_VERSION = "1.2.3-test";

const { CONFIG } = await import("../src/common/config/index.js");
const { runMigrations } = await import("../src/common/db/index.js");
const { JobsService } = await import(
  "../src/features/jobs/service/jobs.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let mcpToken: string;
let dashToken: string;

async function mcpCall(endpoint: string, method: string, params: Record<string, unknown>, id = 1) {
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

describe("Batch 2 Async Jobs, Systemd & Docker MCP Tools", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();
    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Setup initial admin + issue MCP token with mcp:read + mcp:exec
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "batch2admin",
        email: "batch2@local.test",
        name: "Batch2 Admin",
        password: "Batch2Password#1",
      }),
    });
    dashToken = ((await loginRes.json()) as { token: string }).token;

    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Batch2Agent",
          redirect_uris: ["http://127.0.0.1:9999/cb"],
        }),
      })
    ).json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9999/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&scope=mcp:read+mcp:exec`,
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
          scopes: ["mcp:read", "mcp:exec"],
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
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("exec_async runs a background job and get_job_status retrieves completed stdout", async () => {
    const startOut = await mcpCall("/mcp", "tools/call", {
      name: "exec_async",
      arguments: {
        server_id: "srv_local",
        command: "echo step1 && sleep 0.1 && echo step2",
      },
    });
    assert.equal(Boolean(startOut.result?.isError), false);
    const startedJob = JSON.parse(startOut.result.content[0].text) as {
      id: string;
      status: JobStatus;
    };
    assert.ok(startedJob.id.startsWith("job_"));

    // Poll until completed
    let detail: { status: JobStatus; stdout: string; exitCode: number | null } | null = null;
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 50));
      const statusOut = await mcpCall("/mcp", "tools/call", {
        name: "get_job_status",
        arguments: { job_id: startedJob.id },
      }, i + 10);
      detail = JSON.parse(statusOut.result.content[0].text);
      if (detail && detail.status !== JobStatus.RUNNING) break;
    }

    assert.ok(detail);
    assert.equal(detail.status, JobStatus.COMPLETED);
    assert.equal(detail.exitCode, 0);
    assert.match(detail.stdout, /step1/);
    assert.match(detail.stdout, /step2/);

    // Also visible in Dashboard /api/v1/jobs
    const jobsRes = await fetch(`${baseUrl}/api/v1/jobs`, {
      headers: { Authorization: `Bearer ${dashToken}` },
    });
    assert.equal(jobsRes.status, 200);
    const jobsJson = (await jobsRes.json()) as { items: Array<{ id: string }> };
    assert.ok(jobsJson.items.some((j) => j.id === startedJob.id));
  });

  it("cancel_job terminates a long-running background job cleanly", async () => {
    const startOut = await mcpCall("/mcp", "tools/call", {
      name: "exec_async",
      arguments: {
        server_id: "srv_local",
        command: "sleep 30",
      },
    });
    const startedJob = JSON.parse(startOut.result.content[0].text) as { id: string };

    const cancelOut = await mcpCall("/mcp", "tools/call", {
      name: "cancel_job",
      arguments: { job_id: startedJob.id },
    });
    assert.equal(Boolean(cancelOut.result?.isError), false);
    const cancelled = JSON.parse(cancelOut.result.content[0].text) as {
      status: JobStatus;
    };
    assert.equal(cancelled.status, JobStatus.CANCELLED);
  });

  it("rejects shell injection attempts in systemd_manage unit and docker_manage container names", async () => {
    const badUnit = await mcpCall("/mcp", "tools/call", {
      name: "systemd_manage",
      arguments: {
        server_id: "srv_local",
        action: "status",
        unit: "nginx; rm -rf /",
      },
    });
    assert.equal(badUnit.result?.isError, true);
    assert.match(badUnit.result.content[0].text, /Invalid systemd unit name/);

    const badContainer = await mcpCall("/mcp", "tools/call", {
      name: "docker_manage",
      arguments: {
        server_id: "srv_local",
        action: "logs",
        container: "app$(whoami)",
      },
    });
    assert.equal(badContainer.result?.isError, true);
    assert.match(badContainer.result.content[0].text, /Invalid Docker container/);
  });

  it("cancels all running async jobs via JobsService.cancelAllRunning() and exposes unified CONFIG.APP_VERSION", async () => {
    const start1 = await mcpCall("/mcp", "tools/call", {
      name: "exec_async",
      arguments: { server_id: "srv_local", command: "sleep 30" },
    }, 30);
    const start2 = await mcpCall("/mcp", "tools/call", {
      name: "exec_async",
      arguments: { server_id: "srv_local", command: "sleep 30" },
    }, 31);
    const job1 = JSON.parse(start1.result.content[0].text) as { id: string };
    const job2 = JSON.parse(start2.result.content[0].text) as { id: string };

    const cancelledCount = JobsService.cancelAllRunning();
    assert.ok(cancelledCount >= 2);
    assert.equal(JobsService.cancelAllRunning(), 0);

    for (const id of [job1.id, job2.id]) {
      const statusOut = await mcpCall("/mcp", "tools/call", {
        name: "get_job_status",
        arguments: { job_id: id },
      }, 32);
      const detail = JSON.parse(statusOut.result.content[0].text) as {
        status: JobStatus;
        errorMessage: string | null;
      };
      assert.equal(detail.status, JobStatus.CANCELLED);
      assert.match(detail.errorMessage ?? "", /shutdown/i);
    }

    assert.equal(CONFIG.APP_VERSION, "1.2.3-test");

    const ready = (await (
      await fetch(`${baseUrl}/api/v1/health/ready`)
    ).json()) as { version: string };
    assert.equal(ready.version, "1.2.3-test");

    const metrics = (await (
      await fetch(`${baseUrl}/api/v1/metrics/summary`, {
        headers: { Authorization: `Bearer ${dashToken}` },
      })
    ).json()) as { version: string };
    assert.equal(metrics.version, "1.2.3-test");

    const openapi = (await (
      await fetch(`${baseUrl}/api/openapi.json`)
    ).json()) as { info: { version: string } };
    assert.equal(openapi.info.version, "1.2.3-test");

    const initOut = await mcpCall("/mcp", "initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "version-test", version: "1.0.0" },
    }, 33);
    assert.equal(initOut.result?.serverInfo?.version, "1.2.3-test");
  });
});
