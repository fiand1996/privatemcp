import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  AuditAuthType,
  AuditCategory,
  AuditStatus,
  DashboardAnalyticsRange,
  UserRole,
  type DashboardAnalyticsResponse,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-dashboard-analytics-jwt-secret-1234567890123456";
process.env.ENCRYPTION_KEY = "test-dashboard-analytics-enc-key-1234567890123456";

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
const { default: app } = await import("../src/app.js");

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

let server: http.Server;
let baseUrl: string;
let adminToken: string;
let viewerToken: string;

describe("Dashboard Traffic, Latency & Top Tools Analytics", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();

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
        username: "analyticsadmin",
        email: "analyticsadmin@example.test",
        name: "Analytics Admin",
        password: "AnalyticsPassword#1",
      }),
    });
    assert.equal(setupRes.status, 201);
    adminToken = ((await setupRes.json()) as { token: string }).token;

    const now = Date.now();
    db.insert(users)
      .values({
        id: "usr_viewer_analytics",
        sub: "local:analyticsviewer",
        username: "analyticsviewer",
        email: "analyticsviewer@example.test",
        passwordHash: null,
        name: "Analytics Viewer",
        picture: null,
        role: UserRole.VIEWER,
        provider: "local",
        tokenVersion: 0,
        createdAt: now,
        lastLoginAt: now,
      })
      .run();
    viewerToken = AuthService.signSessionToken(
      {
        id: "usr_viewer_analytics",
        sub: "local:analyticsviewer",
        username: "analyticsviewer",
        email: "analyticsviewer@example.test",
        name: "Analytics Viewer",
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
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("requires dashboard authentication, validates range param, and returns zero-filled buckets when empty", async () => {
    const unauth = await fetch(`${baseUrl}/api/v1/dashboard/analytics`);
    assert.equal(unauth.status, 401);

    const invalidRange = await fetch(
      `${baseUrl}/api/v1/dashboard/analytics?range=30d`,
      {
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(invalidRange.status, 400);

    // Default range (24h) accessible to VIEWER as well
    const empty24Res = await fetch(`${baseUrl}/api/v1/dashboard/analytics`, {
      headers: { Authorization: `Bearer ${viewerToken}` },
    });
    assert.equal(empty24Res.status, 200);
    const empty24 = (await empty24Res.json()) as DashboardAnalyticsResponse;
    assert.equal(empty24.range, DashboardAnalyticsRange.LAST_24H);
    assert.equal(empty24.bucketSizeMs, HOUR_MS);
    assert.equal(empty24.buckets.length, 24);
    assert.equal(empty24.totals.calls, 0);
    assert.equal(empty24.totals.avgDurationMs, 0);
    assert.equal(empty24.totals.p95DurationMs, 0);
    assert.deepEqual(empty24.topTools, []);
    assert.deepEqual(empty24.topClients, []);
    assert.deepEqual(empty24.providers, []);

    const empty7dRes = await fetch(
      `${baseUrl}/api/v1/dashboard/analytics?range=7d`,
      {
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(empty7dRes.status, 200);
    const empty7d = (await empty7dRes.json()) as DashboardAnalyticsResponse;
    assert.equal(empty7d.range, DashboardAnalyticsRange.LAST_7D);
    assert.equal(empty7d.bucketSizeMs, DAY_MS);
    assert.equal(empty7d.buckets.length, 7);
    assert.ok(empty7d.buckets.every((b) => b.total === 0));

    // Documented in OpenAPI spec
    const specRes = await fetch(`${baseUrl}/api/openapi.json`);
    assert.equal(specRes.status, 200);
    const spec = (await specRes.json()) as { paths: Record<string, unknown> };
    assert.ok(spec.paths["/api/v1/dashboard/analytics"]);
  });

  it("aggregates 24h/7d buckets, status counts, avg/P95 latency, top 10 tools, top clients, and excludes non-tool calls", async () => {
    const now = Date.now();
    const currentHour = Math.floor(now / HOUR_MS) * HOUR_MS;
    const rows: Array<typeof auditLogs.$inferInsert> = [];
    let seq = 0;

    const pushLog = (
      overrides: Partial<typeof auditLogs.$inferInsert> & {
        toolName: string;
        createdAt: number;
      },
    ) => {
      seq += 1;
      rows.push({
        id: `aud_ana_${seq}`,
        category: AuditCategory.TOOL_CALL,
        action: "tool.call",
        authType: AuditAuthType.API_KEY,
        userId: "usr_1",
        userName: "Admin",
        clientId: "cli_1",
        clientName: "CLI Agent",
        providerId: "server-ops",
        status: AuditStatus.SUCCESS,
        durationMs: 25,
        argsJson: "{}",
        ...overrides,
      });
    };

    // 20 calls for "read_file" in the previous complete hour (guaranteed <= now at any wall-clock second)
    // Durations: 10, 20, ..., 190 (19 values) and 1000 (1 outlier) ->
    // sum = 1900 + 1000 = 2900 -> avg = 145ms
    // sorted[ceil(20*0.95)-1] = sorted[18] = 190ms (p95)
    for (let i = 1; i <= 20; i += 1) {
      const durationMs = i === 20 ? 1000 : i * 10;
      const status =
        i === 18
          ? AuditStatus.ERROR
          : i === 19
            ? AuditStatus.DENIED
            : AuditStatus.SUCCESS;
      pushLog({
        toolName: "read_file",
        providerId: "server-ops",
        clientName: "IDE Client",
        authType: AuditAuthType.API_KEY,
        status,
        durationMs,
        createdAt: currentHour - HOUR_MS + i * 1000,
      });
    }

    // 5 calls for "github__list_issues" 3 hours ago via OAuth
    for (let i = 0; i < 5; i += 1) {
      pushLog({
        toolName: "github__list_issues",
        providerId: "github",
        clientName: "Remote OAuth Agent",
        authType: AuditAuthType.OAUTH,
        status: i === 0 ? AuditStatus.ERROR : AuditStatus.SUCCESS,
        durationMs: (i + 1) * 100, // 100, 200, 300, 400, 500 -> avg 300, p95 500
        createdAt: currentHour - 3 * HOUR_MS + i * 1000,
      });
    }

    // 10 additional distinct tools (1 call each) in the last 24h to verify Top 10 cap (12 total tools -> top 10 returned)
    for (let i = 1; i <= 10; i += 1) {
      pushLog({
        toolName: `extra_tool_${i}`,
        providerId: "extra-provider",
        clientName: "Batch Runner",
        authType: AuditAuthType.API_KEY,
        status: AuditStatus.SUCCESS,
        durationMs: 40 + i,
        createdAt: currentHour - 2 * HOUR_MS + i * 1000,
      });
    }

    // Non-tool_call rows inside 24h window -> MUST be excluded from analytics
    pushLog({
      category: AuditCategory.ADMIN_MUTATION,
      action: "provider.created",
      toolName: "provider.created",
      clientName: "Web Dashboard",
      authType: AuditAuthType.SESSION,
      status: AuditStatus.SUCCESS,
      durationMs: 5000,
      createdAt: currentHour - HOUR_MS + 50_000,
    });
    pushLog({
      category: AuditCategory.AUTH_ACCESS,
      action: "auth.login",
      toolName: "auth.login",
      clientName: "Web Dashboard",
      authType: AuditAuthType.SESSION,
      status: AuditStatus.ERROR,
      durationMs: 4000,
      createdAt: currentHour - HOUR_MS + 51_000,
    });

    // Historical calls 3 days ago and 5 days ago -> excluded from 24h, INCLUDED in 7d
    pushLog({
      toolName: "read_file",
      providerId: "server-ops",
      clientName: "IDE Client",
      authType: AuditAuthType.API_KEY,
      status: AuditStatus.SUCCESS,
      durationMs: 60,
      createdAt: now - 3 * DAY_MS,
    });
    pushLog({
      toolName: "github__list_issues",
      providerId: "github",
      clientName: "Remote OAuth Agent",
      authType: AuditAuthType.OAUTH,
      status: AuditStatus.DENIED,
      durationMs: 80,
      createdAt: now - 5 * DAY_MS,
    });

    // Too old (10 days ago) -> excluded from BOTH 24h and 7d
    pushLog({
      toolName: "ancient_tool",
      providerId: "old-provider",
      clientName: "Old Client",
      authType: AuditAuthType.API_KEY,
      status: AuditStatus.SUCCESS,
      durationMs: 9999,
      createdAt: now - 10 * DAY_MS,
    });

    db.insert(auditLogs).values(rows).run();

    // Verify 24h analytics
    const res24 = await fetch(
      `${baseUrl}/api/v1/dashboard/analytics?range=24h`,
      {
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(res24.status, 200);
    const data24 = (await res24.json()) as DashboardAnalyticsResponse;

    assert.equal(data24.buckets.length, 24);
    // Verify continuous hourly buckets
    for (let i = 1; i < data24.buckets.length; i += 1) {
      assert.equal(
        data24.buckets[i]!.bucketStart - data24.buckets[i - 1]!.bucketStart,
        HOUR_MS,
      );
    }

    // 20 (read_file) + 5 (github) + 10 (extra) = 35 calls in 24h
    assert.equal(data24.totals.calls, 35);
    assert.equal(data24.totals.success, 32);
    assert.equal(data24.totals.error, 2);
    assert.equal(data24.totals.denied, 1);

    // Sum of bucket totals must match totals.calls
    const bucketSum24 = data24.buckets.reduce((s, b) => s + b.total, 0);
    assert.equal(bucketSum24, 35);

    // Previous complete hour bucket (index 22) has 20 calls (18 ok, 1 error, 1 denied)
    const prevHourBucket = data24.buckets[data24.buckets.length - 2]!;
    assert.equal(prevHourBucket.total, 20);
    assert.equal(prevHourBucket.success, 18);
    assert.equal(prevHourBucket.error, 1);
    assert.equal(prevHourBucket.denied, 1);

    // Top 10 tools cap & exact latency checks
    assert.equal(data24.topTools.length, 10);
    const top1 = data24.topTools[0]!;
    assert.equal(top1.toolName, "read_file");
    assert.equal(top1.providerId, "server-ops");
    assert.equal(top1.calls, 20);
    assert.equal(top1.errorCount, 1);
    assert.equal(top1.deniedCount, 1);
    assert.equal(top1.avgDurationMs, 145);
    assert.equal(top1.p95DurationMs, 190);

    const top2 = data24.topTools[1]!;
    assert.equal(top2.toolName, "github__list_issues");
    assert.equal(top2.providerId, "github");
    assert.equal(top2.calls, 5);
    assert.equal(top2.errorCount, 1);
    assert.equal(top2.deniedCount, 0);
    assert.equal(top2.avgDurationMs, 300);
    assert.equal(top2.p95DurationMs, 500);

    // Non-tool_call rows excluded
    assert.equal(
      data24.topTools.some((t) => t.toolName === "provider.created"),
      false,
    );
    assert.equal(
      data24.topClients.some((c) => c.clientName === "Web Dashboard"),
      false,
    );

    // Top clients ordering
    assert.equal(data24.topClients[0]?.clientName, "IDE Client");
    assert.equal(data24.topClients[0]?.authType, AuditAuthType.API_KEY);
    assert.equal(data24.topClients[0]?.calls, 20);
    assert.equal(data24.topClients[1]?.clientName, "Batch Runner");
    assert.equal(data24.topClients[1]?.calls, 10);
    assert.equal(data24.topClients[2]?.clientName, "Remote OAuth Agent");
    assert.equal(data24.topClients[2]?.authType, AuditAuthType.OAUTH);
    assert.equal(data24.topClients[2]?.calls, 5);

    // Per-provider latency breakdown
    const ghProv = data24.providers.find((p) => p.providerId === "github");
    assert.ok(ghProv);
    assert.equal(ghProv.calls, 5);
    assert.equal(ghProv.avgDurationMs, 300);
    assert.equal(ghProv.p95DurationMs, 500);

    // Verify 7d analytics includes 3-day-old and 5-day-old rows, excludes 10-day-old row
    const res7d = await fetch(
      `${baseUrl}/api/v1/dashboard/analytics?range=7d`,
      {
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(res7d.status, 200);
    const data7d = (await res7d.json()) as DashboardAnalyticsResponse;
    assert.equal(data7d.buckets.length, 7);
    for (let i = 1; i < data7d.buckets.length; i += 1) {
      assert.equal(
        data7d.buckets[i]!.bucketStart - data7d.buckets[i - 1]!.bucketStart,
        DAY_MS,
      );
    }
    assert.equal(data7d.totals.calls, 37);
    assert.equal(data7d.totals.denied, 2);
    assert.equal(
      data7d.buckets.reduce((s, b) => s + b.total, 0),
      37,
    );
    assert.equal(
      data7d.topTools.some((t) => t.toolName === "ancient_tool"),
      false,
    );
  });
});
