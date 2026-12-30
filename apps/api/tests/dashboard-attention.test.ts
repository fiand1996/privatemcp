import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { eq } from "drizzle-orm";
import {
  DashboardAttentionKind,
  DashboardAttentionSeverity,
  McpScope,
  ProviderStatus,
  ServerDriver,
  ServerStatus,
  ToolDriftChangeKind,
  UpstreamAuthType,
  UpstreamOAuthStatus,
  UpstreamToolReviewStatus,
  UpstreamTransport,
  UserRole,
  type DashboardSummary,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-dashboard-attention-jwt-secret-1234567890123456";
process.env.ENCRYPTION_KEY = "test-dashboard-attention-enc-key-1234567890123456";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { users } = await import("../src/features/auth/schema/auth.schema.js");
const { apiKeys } = await import(
  "../src/features/api-keys/schema/api-keys.schema.js"
);
const { mcpProviders } = await import(
  "../src/features/providers/schema/providers.schema.js"
);
const { servers } = await import(
  "../src/features/servers/schema/servers.schema.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let adminToken: string;
let viewerToken: string;
let viewerUserId: string;

describe("Dashboard Needs Attention aggregation", () => {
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

    // Create initial admin
    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "dashadmin",
        email: "dashadmin@example.test",
        name: "Dash Admin",
        password: "DashAdminPassword#1",
      }),
    });
    assert.equal(setupRes.status, 201);
    adminToken = ((await setupRes.json()) as { token: string }).token;

    // Create a VIEWER user for RBAC verification on expiring API keys
    const now = Date.now();
    viewerUserId = "usr_viewer_dash_test";
    db.insert(users)
      .values({
        id: viewerUserId,
        sub: "local:dashviewer",
        email: "viewer@example.test",
        username: "dashviewer",
        passwordHash: null,
        name: "Dash Viewer",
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
        id: viewerUserId,
        sub: "local:dashviewer",
        username: "dashviewer",
        email: "viewer@example.test",
        name: "Dash Viewer",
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

  it("returns empty attention array on a clean healthy instance", async () => {
    const res = await fetch(`${baseUrl}/api/v1/dashboard/summary`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(res.status, 200);
    const summary = (await res.json()) as DashboardSummary;
    assert.deepEqual(summary.attention, []);
  });

  it("aggregates all attention kinds, sorts by severity, excludes disabled/irrelevant resources, redacts secrets, and scopes API keys by role", async () => {
    const now = Date.now();
    const oneDayMs = 24 * 60 * 60 * 1000;

    // 1. Enabled provider with OAuth expired + provider error (containing secret-like string)
    const expiredProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "prov-oauth-expired",
        name: "Expired OAuth MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: "http://127.0.0.1:49001/mcp",
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(expiredProvRes.status, 201);
    const expiredProv = (await expiredProvRes.json()) as { id: string };
    db.update(mcpProviders)
      .set({
        status: ProviderStatus.ERROR,
        lastError:
          "Upstream failed with Bearer secret-leak-token-abc and pmcp_k_should_never_leak_123",
        oauthMetaJson: JSON.stringify({
          status: UpstreamOAuthStatus.EXPIRED,
          lastError: "Token refresh failed (invalid_grant)",
        }),
      })
      .where(eq(mcpProviders.id, expiredProv.id))
      .run();

    // 2. Enabled provider with OAuth error
    const oauthErrProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "prov-oauth-error",
        name: "Errored OAuth MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: "http://127.0.0.1:49002/mcp",
        authType: UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS,
        allowPrivateNetwork: true,
        oauth: { clientId: "cid_err" },
      }),
    });
    assert.equal(oauthErrProvRes.status, 201);
    const oauthErrProv = (await oauthErrProvRes.json()) as { id: string };
    db.update(mcpProviders)
      .set({
        oauthMetaJson: JSON.stringify({
          status: UpstreamOAuthStatus.ERROR,
          clientId: "cid_err",
          lastError: "client_secret=super_secret_xyz rejected by token endpoint",
        }),
      })
      .where(eq(mcpProviders.id, oauthErrProv.id))
      .run();

    // 3. Enabled provider with OAuth pending authorization
    const oauthPendingRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "prov-oauth-pending",
        name: "Pending OAuth MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: "http://127.0.0.1:49003/mcp",
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(oauthPendingRes.status, 201);
    const oauthPendingProv = (await oauthPendingRes.json()) as { id: string };

    // 4. Enabled provider with 2 drifted tools & 1 pending tool
    const driftProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "prov-drift-pending",
        name: "Drift & Pending MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: "http://127.0.0.1:49004/mcp",
        authType: UpstreamAuthType.NONE,
        allowPrivateNetwork: true,
        autoEnableNewTools: false,
      }),
    });
    assert.equal(driftProvRes.status, 201);
    const driftProv = (await driftProvRes.json()) as { id: string };
    db.update(mcpProviders)
      .set({
        status: ProviderStatus.ONLINE,
        cachedToolsJson: JSON.stringify([
          { name: "tool_a", description: "A", inputSchema: { type: "object" } },
          { name: "tool_b", description: "B", inputSchema: { type: "object" } },
          { name: "tool_c", description: "C", inputSchema: { type: "object" } },
        ]),
        toolPoliciesJson: JSON.stringify({
          tool_a: {
            enabled: false,
            requiredScope: McpScope.READ,
            readonlyAllowed: true,
            reviewStatus: UpstreamToolReviewStatus.DRIFTED,
            drift: {
              previousFingerprint: "old_a",
              currentFingerprint: "new_a",
              changedFields: [ToolDriftChangeKind.DESCRIPTION],
              detectedAt: now,
            },
          },
          tool_b: {
            enabled: false,
            requiredScope: McpScope.WRITE,
            readonlyAllowed: false,
            reviewStatus: UpstreamToolReviewStatus.DRIFTED,
            drift: {
              previousFingerprint: "old_b",
              currentFingerprint: "new_b",
              changedFields: [ToolDriftChangeKind.INPUT_SCHEMA],
              detectedAt: now,
            },
          },
          tool_c: {
            enabled: false,
            requiredScope: McpScope.READ,
            readonlyAllowed: true,
            reviewStatus: UpstreamToolReviewStatus.PENDING_APPROVAL,
            drift: null,
          },
        }),
      })
      .where(eq(mcpProviders.id, driftProv.id))
      .run();

    // 5. Disabled provider with error + OAuth expired -> MUST NOT appear
    const disabledProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "prov-disabled-ignored",
        name: "Disabled Ignored MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: "http://127.0.0.1:49005/mcp",
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
        allowPrivateNetwork: true,
        enabled: false,
      }),
    });
    assert.equal(disabledProvRes.status, 201);
    const disabledProv = (await disabledProvRes.json()) as { id: string };
    db.update(mcpProviders)
      .set({
        status: ProviderStatus.ERROR,
        lastError: "Should be ignored because disabled",
        oauthMetaJson: JSON.stringify({
          status: UpstreamOAuthStatus.EXPIRED,
        }),
      })
      .where(eq(mcpProviders.id, disabledProv.id))
      .run();

    // 6. Servers: enabled offline, enabled error, and disabled offline (ignored)
    db.insert(servers)
      .values([
        {
          id: "srv_offline_enabled",
          name: "Edge Node Offline",
          description: "",
          driver: ServerDriver.SSH,
          host: "10.0.0.10",
          port: 22,
          username: "ops",
          allowedPathsJson: "[]",
          blockedPathsJson: "[]",
          enabled: true,
          status: ServerStatus.OFFLINE,
          lastError: "Connection timed out",
          createdAt: now,
          updatedAt: now,
        },
        {
          id: "srv_error_enabled",
          name: "Edge Node Error",
          description: "",
          driver: ServerDriver.SSH,
          host: "10.0.0.11",
          port: 22,
          username: "ops",
          allowedPathsJson: "[]",
          blockedPathsJson: "[]",
          enabled: true,
          status: ServerStatus.ERROR,
          lastError: "SSH handshake failed",
          createdAt: now,
          updatedAt: now,
        },
        {
          id: "srv_offline_disabled",
          name: "Disabled Offline Node",
          description: "",
          driver: ServerDriver.SSH,
          host: "10.0.0.12",
          port: 22,
          username: "ops",
          allowedPathsJson: "[]",
          blockedPathsJson: "[]",
          enabled: false,
          status: ServerStatus.OFFLINE,
          lastError: "Ignored",
          createdAt: now,
          updatedAt: now,
        },
      ])
      .run();

    // 7. API keys:
    // - Admin key expiring in 3 days -> INCLUDED for admin, EXCLUDED for viewer
    // - Admin key expiring in 30 days -> EXCLUDED
    // - Admin key revoked (expiring in 2 days) -> EXCLUDED
    // - Admin key already expired -> EXCLUDED
    // - Viewer key expiring in 2 days -> INCLUDED for both admin and viewer
    const expiringAdminKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Admin Soon Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: [],
        readonlyOnly: true,
        expiresInDays: 3,
      }),
    });
    assert.equal(expiringAdminKeyRes.status, 201);
    const { apiKey: adminSoonKey, secret: adminSoonSecret } =
      (await expiringAdminKeyRes.json()) as {
        apiKey: { id: string };
        secret: string;
      };

    const farFutureKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Admin Far Future Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: [],
        readonlyOnly: true,
        expiresInDays: 30,
      }),
    });
    assert.equal(farFutureKeyRes.status, 201);

    const revokedKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Revoked Expiring Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: [],
        readonlyOnly: true,
        expiresInDays: 2,
      }),
    });
    const { apiKey: revokedKey } = (await revokedKeyRes.json()) as {
      apiKey: { id: string };
    };
    await fetch(`${baseUrl}/api/v1/api-keys/${revokedKey.id}/revoke`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}` },
    });

    const alreadyExpiredKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Already Expired Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: [],
        readonlyOnly: true,
        expiresInDays: 1,
      }),
    });
    const { apiKey: alreadyExpiredKey } = (await alreadyExpiredKeyRes.json()) as {
      apiKey: { id: string };
    };
    db.update(apiKeys)
      .set({ expiresAt: now - oneDayMs })
      .where(eq(apiKeys.id, alreadyExpiredKey.id))
      .run();

    const viewerExpiringKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerToken}`,
      },
      body: JSON.stringify({
        name: "Viewer Soon Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: [],
        readonlyOnly: true,
        expiresInDays: 2,
      }),
    });
    assert.equal(viewerExpiringKeyRes.status, 201);
    const { apiKey: viewerSoonKey, secret: viewerSoonSecret } =
      (await viewerExpiringKeyRes.json()) as {
        apiKey: { id: string };
        secret: string;
      };

    // Fetch summary as ADMIN
    const adminSummaryRes = await fetch(`${baseUrl}/api/v1/dashboard/summary`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(adminSummaryRes.status, 200);
    const adminSummaryText = await adminSummaryRes.text();

    // Ensure no raw secrets or tokens leaked anywhere in the response
    assert.equal(adminSummaryText.includes(adminSoonSecret), false);
    assert.equal(adminSummaryText.includes(viewerSoonSecret), false);
    assert.equal(adminSummaryText.includes("secret-leak-token-abc"), false);
    assert.equal(
      adminSummaryText.includes("pmcp_k_should_never_leak_123"),
      false,
    );
    assert.equal(adminSummaryText.includes("super_secret_xyz"), false);

    const adminSummary = JSON.parse(adminSummaryText) as DashboardSummary;
    const attention = adminSummary.attention;

    // Verify all 8 DashboardAttentionKind entries are present
    const kinds = new Set(attention.map((a) => a.kind));
    assert.ok(kinds.has(DashboardAttentionKind.PROVIDER_OAUTH_EXPIRED));
    assert.ok(kinds.has(DashboardAttentionKind.PROVIDER_OAUTH_ERROR));
    assert.ok(kinds.has(DashboardAttentionKind.PROVIDER_ERROR));
    assert.ok(kinds.has(DashboardAttentionKind.SERVER_OFFLINE));
    assert.ok(kinds.has(DashboardAttentionKind.PROVIDER_TOOL_DRIFT));
    assert.ok(kinds.has(DashboardAttentionKind.PROVIDER_OAUTH_PENDING));
    assert.ok(kinds.has(DashboardAttentionKind.API_KEY_EXPIRING));
    assert.ok(kinds.has(DashboardAttentionKind.PROVIDER_TOOLS_PENDING));

    // Verify counts and target paths
    const driftItem = attention.find(
      (a) => a.kind === DashboardAttentionKind.PROVIDER_TOOL_DRIFT,
    );
    assert.equal(driftItem?.count, 2);
    assert.equal(driftItem?.targetPath, `/providers/${driftProv.id}`);

    const pendingToolsItem = attention.find(
      (a) => a.kind === DashboardAttentionKind.PROVIDER_TOOLS_PENDING,
    );
    assert.equal(pendingToolsItem?.count, 1);
    assert.equal(pendingToolsItem?.targetPath, `/providers/${driftProv.id}`);

    const pendingOAuthItem = attention.find(
      (a) => a.kind === DashboardAttentionKind.PROVIDER_OAUTH_PENDING,
    );
    assert.equal(
      pendingOAuthItem?.targetPath,
      `/providers/${oauthPendingProv.id}`,
    );

    const offlineServers = attention.filter(
      (a) => a.kind === DashboardAttentionKind.SERVER_OFFLINE,
    );
    assert.equal(offlineServers.length, 2);
    assert.ok(
      offlineServers.every((s) => s.targetPath === "/providers/server-ops"),
    );

    // Verify disabled provider, disabled server, far-future/revoked/expired keys are excluded
    assert.equal(
      attention.some((a) => a.id.includes(disabledProv.id)),
      false,
    );
    assert.equal(
      attention.some((a) => a.id.includes("srv_offline_disabled")),
      false,
    );
    const expiringKeyItems = attention.filter(
      (a) => a.kind === DashboardAttentionKind.API_KEY_EXPIRING,
    );
    assert.equal(expiringKeyItems.length, 2);
    assert.ok(
      expiringKeyItems.some((k) => k.id === `api_key_expiring:${adminSoonKey.id}`),
    );
    assert.ok(
      expiringKeyItems.some(
        (k) => k.id === `api_key_expiring:${viewerSoonKey.id}`,
      ),
    );
    assert.ok(
      expiringKeyItems.every((k) => k.targetPath === "/access?tab=api-keys"),
    );

    // Verify strict severity ordering: danger -> warning -> info
    const sevRank: Record<DashboardAttentionSeverity, number> = {
      [DashboardAttentionSeverity.DANGER]: 0,
      [DashboardAttentionSeverity.WARNING]: 1,
      [DashboardAttentionSeverity.INFO]: 2,
    };
    for (let i = 1; i < attention.length; i += 1) {
      assert.ok(
        sevRank[attention[i - 1]!.severity] <= sevRank[attention[i]!.severity],
        `Expected ${attention[i - 1]!.severity} before ${attention[i]!.severity}`,
      );
    }

    // Fetch summary as VIEWER -> sees own expiring key, NOT admin's expiring key
    const viewerSummaryRes = await fetch(
      `${baseUrl}/api/v1/dashboard/summary`,
      {
        headers: { Authorization: `Bearer ${viewerToken}` },
      },
    );
    assert.equal(viewerSummaryRes.status, 200);
    const viewerSummary = (await viewerSummaryRes.json()) as DashboardSummary;
    const viewerExpiringKeys = viewerSummary.attention.filter(
      (a) => a.kind === DashboardAttentionKind.API_KEY_EXPIRING,
    );
    assert.equal(viewerExpiringKeys.length, 1);
    assert.equal(
      viewerExpiringKeys[0]?.id,
      `api_key_expiring:${viewerSoonKey.id}`,
    );
  });
});
