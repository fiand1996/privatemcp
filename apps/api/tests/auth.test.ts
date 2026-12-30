import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { UserRole } from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.OIDC_ISSUER_URL = "";
process.env.OIDC_CLIENT_ID = "";
process.env.JWT_SECRET = "test-local-auth-jwt-secret-12345678901234567890";
process.env.ENCRYPTION_KEY = "test-local-auth-enc-key-12345678901234567890";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { runMigrations } = await import("../src/common/db/index.js");
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;

describe("Local Username/Password Primary Auth + Optional OIDC Suite", () => {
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

  it("requires initial admin setup on fresh DB, locks setup afterwards, and supports password login & change-password", async () => {
    // 1. Fresh DB reports setupRequired: true and oidcEnabled: false
    const cfg0 = (await (
      await fetch(`${baseUrl}/api/v1/auth/config`)
    ).json()) as {
      setupRequired: boolean;
      oidcEnabled: boolean;
    };
    assert.equal(cfg0.setupRequired, true);
    assert.equal(cfg0.oidcEnabled, false);

    // Removed legacy dev-login endpoint must return 404
    const devLoginRes = await fetch(`${baseUrl}/api/v1/auth/dev-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "bypass@local.dev", name: "Bypass" }),
    });
    assert.equal(devLoginRes.status, 404);

    // 2. Initial admin setup succeeds
    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "203.0.113.10",
        "User-Agent": "SetupBrowser/1.0",
      },
      body: JSON.stringify({
        username: "admin",
        name: "Test Admin",
        email: "admin@example.com",
        password: "MyStrongPassword!2026",
      }),
    });
    assert.equal(setupRes.status, 201);
    const setupData = (await setupRes.json()) as {
      user: { username: string; role: string; hasPassword: boolean };
      token: string;
    };
    assert.equal(setupData.user.username, "admin");
    assert.equal(setupData.user.role, UserRole.ADMIN);
    assert.equal(setupData.user.hasPassword, true);

    // 3. Config now reports setupRequired: false and a second setup is rejected (403)
    const cfg1 = (await (
      await fetch(`${baseUrl}/api/v1/auth/config`)
    ).json()) as { setupRequired: boolean };
    assert.equal(cfg1.setupRequired, false);

    const secondSetup = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "attacker",
        name: "Attacker",
        password: "AnotherPassword!2026",
      }),
    });
    assert.equal(secondSetup.status, 403);

    // 4. Wrong password rejected with 401 and logged to Audit without leaking password
    const badLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.55",
        "User-Agent": "BruteClient/1.0",
      },
      body: JSON.stringify({
        identifier: "admin",
        password: "WrongPasswordAttempt!",
      }),
    });
    assert.equal(badLogin.status, 401);

    // 5. Login succeeds with username AND with email (case-insensitive)
    const byUser = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier: "ADMIN",
        password: "MyStrongPassword!2026",
      }),
    });
    assert.equal(byUser.status, 200);

    const byEmail = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier: "Admin@Example.com",
        password: "MyStrongPassword!2026",
      }),
    });
    assert.equal(byEmail.status, 200);
    const { token: sessionToken } = (await byEmail.json()) as { token: string };

    // 6. Verify audit recorded auth.login.failed with IP/UA and zero plaintext password
    const failAudit = (await (
      await fetch(`${baseUrl}/api/v1/audit?action=auth.login.failed`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      })
    ).json()) as {
      items: Array<{ ipAddress: string; userAgent: string; argsJson: string }>;
    };
    assert.ok(failAudit.items.length >= 1);
    assert.equal(failAudit.items[0]!.ipAddress, "198.51.100.55");
    assert.equal(failAudit.items[0]!.userAgent, "BruteClient/1.0");
    assert.ok(!failAudit.items[0]!.argsJson.includes("WrongPasswordAttempt!"));

    // 7. Change password rejects wrong currentPassword and accepts valid update
    const badChange = await fetch(`${baseUrl}/api/v1/auth/change-password`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({
        currentPassword: "wrong-current",
        newPassword: "NewStrongPassword!2026",
      }),
    });
    assert.equal(badChange.status, 401);

    const okChange = await fetch(`${baseUrl}/api/v1/auth/change-password`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({
        currentPassword: "MyStrongPassword!2026",
        newPassword: "NewStrongPassword!2026",
      }),
    });
    assert.equal(okChange.status, 200);

    // Old password now fails, new password works
    const oldLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier: "admin",
        password: "MyStrongPassword!2026",
      }),
    });
    assert.equal(oldLogin.status, 401);

    const newLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier: "admin",
        password: "NewStrongPassword!2026",
      }),
    });
    assert.equal(newLogin.status, 200);
    const { token: freshToken } = (await newLogin.json()) as { token: string };

    // 8. OIDC email linking (with verified email) preserves ADMIN role & existing local password
    const linked = await AuthService.upsertUser({
      sub: "oidc:https://auth.example.com:sub-999",
      email: "admin@example.com",
      emailVerified: true,
      name: "Admin OIDC",
      provider: "OIDC",
    });
    assert.equal(linked.username, "admin");
    assert.equal(linked.role, UserRole.ADMIN);
    assert.equal(linked.hasPassword, true);

    // 9. Built-in OAuth 2.1 MCP flow works end-to-end with pure password login (no OIDC!)
    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Web MCP Client",
          redirect_uris: ["https://mcp-client.example.com/oauth/callback"],
        }),
      })
    ).json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto
      .createHash("sha256")
      .update(verifier)
      .digest("base64url");

    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("https://mcp-client.example.com/oauth/callback")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { redirect: "manual" },
    );
    assert.equal(authRes.status, 302);
    const consentId = new URL(
      authRes.headers.get("location")!,
      baseUrl,
    ).searchParams.get("id")!;

    const consentDecision = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${freshToken}`,
        },
        body: JSON.stringify({
          consentId,
          approved: true,
          scopes: ["mcp:read"],
          allowedServerIds: ["srv_local"],
        }),
      })
    ).json()) as { redirectTo: string };
    const code = new URL(consentDecision.redirectTo).searchParams.get("code")!;

    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://mcp-client.example.com/oauth/callback",
        client_id: cli.client_id,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokenRes.status, 200);
    const { access_token } = (await tokenRes.json()) as { access_token: string };
    assert.ok(access_token.startsWith("amcp_at_"));
  });
});
