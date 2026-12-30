import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import os from "node:os";
import {
  ServerAuthType,
  ServerDriver,
  ServerStatus,
  UserRole,
} from "@repo/contracts";

// Ensure default behavior is tested without ENABLE_LOCAL_SERVER set
delete process.env.ENABLE_LOCAL_SERVER;
delete process.env.LOCAL_EXEC_UID;
delete process.env.LOCAL_EXEC_GID;
process.env.DATABASE_URL = ":memory:";
process.env.JWT_SECRET = "test-local-default-jwt-secret-1234567890123456";
process.env.ENCRYPTION_KEY = "test-local-default-enc-key-1234567890123456";
process.env.ADMIN_PASSWORD = "test-bootstrap-admin-secret";
process.env.METRICS_API_KEY = "test-metrics-secret";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { CONFIG } = await import("../src/common/config/index.js");
const { db, runMigrations } = await import("../src/common/db/index.js");
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { servers } = await import(
  "../src/features/servers/schema/servers.schema.js"
);
const { buildLocalSpawnOptions } = await import(
  "../src/features/servers/drivers/local.driver.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let adminToken: string;

describe("Local server driver disabled by default & spawn isolation", () => {
  before(async () => {
    runMigrations();

    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "admin",
        email: "admin@example.local",
        password: "AdminPassword123!",
        name: "Admin",
      }),
    });
    assert.equal(setupRes.status, 201);
    const setupJson = (await setupRes.json()) as {
      token: string;
      user: { role: UserRole };
    };
    assert.equal(setupJson.user.role, UserRole.ADMIN);
    adminToken = setupJson.token;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("defaults ENABLE_LOCAL_SERVER to false and skips seeding srv_local", () => {
    assert.equal(CONFIG.ENABLE_LOCAL_SERVER, false);
    ServersService.ensureDefaultLocalServer();
    assert.equal(ServersService.list().length, 0);
  });

  it("rejects creating a local server via API and service when ENABLE_LOCAL_SERVER is false", async () => {
    assert.throws(
      () =>
        ServersService.create({
          name: "Direct Local",
          driver: ServerDriver.LOCAL,
        }),
      /Local server driver is disabled/,
    );

    const res = await fetch(`${baseUrl}/api/v1/servers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "API Local",
        driver: ServerDriver.LOCAL,
      }),
    });
    assert.equal(res.status, 403);
    const body = (await res.json()) as {
      error?: string;
      message?: string;
    };
    assert.match(body.message ?? "", /Local server driver is disabled/);
  });

  it("refuses executing a pre-existing local server row when ENABLE_LOCAL_SERVER is false", async () => {
    const now = Date.now();
    db.insert(servers)
      .values({
        id: "srv_local",
        name: "Legacy Local Row",
        description: "Pre-existing row",
        driver: ServerDriver.LOCAL,
        host: "127.0.0.1",
        port: null,
        username: "legacy",
        authType: ServerAuthType.NONE,
        encryptedCredential: null,
        encryptedPassphrase: null,
        hostKeyFingerprint: null,
        tagsJson: "[]",
        status: ServerStatus.ONLINE,
        lastCheckedAt: now,
        lastError: null,
        osInfo: null,
        enabled: true,
        createdAt: now,
        updatedAt: now,
      })
      .run();

    assert.throws(
      () => ServersService.getExecutor("srv_local"),
      /Local server driver is disabled/,
    );

    const testRes = await fetch(`${baseUrl}/api/v1/servers/srv_local/test`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${adminToken}`,
      },
    });
    assert.equal(testRes.status, 200);
    const payload = (await testRes.json()) as { ok: boolean; error?: string };
    assert.equal(payload.ok, false);
    assert.match(payload.error ?? "", /Local server driver is disabled/);
  });

  it("buildLocalSpawnOptions avoids gateway cwd, strips gateway secrets, and forwards uid/gid", () => {
    const defaultOpts = buildLocalSpawnOptions();
    assert.notEqual(defaultOpts.cwd, process.cwd());
    assert.equal(defaultOpts.env.JWT_SECRET, undefined);
    assert.equal(defaultOpts.env.ENCRYPTION_KEY, undefined);
    assert.equal(defaultOpts.env.DATABASE_URL, undefined);
    assert.equal(defaultOpts.env.METRICS_API_KEY, undefined);
    assert.equal(defaultOpts.env.ADMIN_PASSWORD, undefined);
    assert.equal(defaultOpts.uid, undefined);
    assert.equal(defaultOpts.gid, undefined);

    const isolatedOpts = buildLocalSpawnOptions(undefined, {
      uid: 65534,
      gid: 65534,
    });
    assert.equal(isolatedOpts.cwd, os.tmpdir());
    assert.equal(isolatedOpts.uid, 65534);
    assert.equal(isolatedOpts.gid, 65534);

    const explicitCwdOpts = buildLocalSpawnOptions("/var/tmp", {
      uid: 1001,
      gid: 1001,
    });
    assert.equal(explicitCwdOpts.cwd, "/var/tmp");
    assert.equal(explicitCwdOpts.uid, 1001);
    assert.equal(explicitCwdOpts.gid, 1001);
  });
});
