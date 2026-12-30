import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { eq } from "drizzle-orm";
import jwt from "jsonwebtoken";
import {
  ServerDriver,
  UpstreamAuthType,
  UpstreamTransport,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.ENABLE_STDIO_PROVIDERS = "true";
process.env.JWT_SECRET = "test-secret-jwt-123456789012345678901234567890";
process.env.ENCRYPTION_KEY = "test-secret-enc-123456789012345678901234567890";
process.env.METRICS_API_KEY = "test-metrics-secret-key-1234567890";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { auditLogs } = await import(
  "../src/features/audit/schema/audit.schema.js"
);
const { fileRevisions } = await import(
  "../src/features/servers/schema/servers.schema.js"
);
const { oauthClients } = await import(
  "../src/features/oauth/schema/oauth.schema.js"
);
const { OAuthService } = await import(
  "../src/features/oauth/service/oauth.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { PolicyService } = await import(
  "../src/features/servers/service/policy.service.js"
);
const { RevisionsService, ENCRYPTED_REVISION_PREFIX } = await import(
  "../src/features/servers/service/revisions.service.js"
);
const { LocalServerDriver } = await import(
  "../src/features/servers/drivers/local.driver.js"
);
const { resolveSftpCanonicalPath } = await import(
  "../src/features/servers/drivers/ssh.driver.js"
);
const {
  assertSafePublicHttpsUrl,
  isPrivateOrReservedIp,
  JWT_BEARER_ASSERTION_TYPE,
  validateCimdDocument,
} = await import("../src/features/oauth/service/cimd.service.js");
const {
  assertSafeUpstreamUrl,
  closeSsrfDispatcher,
  createSsrfLookup,
  createSsrfProtectedAgent,
  ssrfSafeFetch,
} = await import("../src/features/providers/drivers/ssrf.js");
const { createHeaderInjectingFetch } = await import(
  "../src/features/providers/drivers/upstream-http.driver.js"
);
const { extractClientIp } = await import(
  "../src/common/middleware/request-context.js"
);
const { createRateLimiter } = await import(
  "../src/common/middleware/rate-limit.middleware.js"
);
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let adminToken: string;
let operatorToken: string;

describe("Security Hardening Regression Suite", () => {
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

    // First user becomes ADMIN
    const adminRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "secadmin",
        email: "admin@sec.test",
        name: "Admin",
        password: "SecAdminPassword#1",
      }),
    });
    adminToken = ((await adminRes.json()) as { token: string }).token;

    // Second user becomes OPERATOR
    const opUser = await AuthService.upsertUser({
      sub: "local:operator@sec.test",
      email: "operator@sec.test",
      name: "Operator",
      provider: "local",
    });
    operatorToken = AuthService.signSessionToken(opUser);
  });

  after(async () => {
    await closeSsrfDispatcher();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("blocks javascript:, data:, fragment, and non-loopback http redirect_uris in DCR", async () => {
    const badUris = [
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "http://evil.example.com/cb",
      "https://good.example.com/cb#frag",
    ];

    for (const uri of badUris) {
      const res = await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "Evil", redirect_uris: [uri] }),
      });
      assert.equal(res.status, 400, `Expected 400 for unsafe redirect_uri: ${uri}`);
    }

    // Valid HTTPS redirect_uris must succeed
    const platformRedirects = [
      ["GeminiWeb", "https://oauth-redirect.googleusercontent.com/r/abc123"],
      ["ChatGPT", "https://chatgpt.com/connector_platform_oauth_redirect"],
      ["Grok", "https://grok.com/connectors/oauth/callback"],
      ["ExampleClient", "https://client.example.com/oauth/callback"],
      ["Claude", "https://claude.ai/api/mcp/auth_callback"],
    ];

    for (const [clientName, redirectUri] of platformRedirects) {
      const okRes = await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: clientName,
          redirect_uris: [redirectUri],
        }),
      });
      assert.equal(okRes.status, 201, `Expected 201 for ${clientName}`);
    }
  });

  it("advertises CIMD & private_key_jwt support, blocks SSRF client_id URLs, and validates CIMD documents", async () => {
    const meta = (await (
      await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)
    ).json()) as {
      client_id_metadata_document_supported?: boolean;
      token_endpoint_auth_methods_supported?: string[];
      token_endpoint_auth_signing_alg_values_supported?: string[];
    };
    assert.equal(meta.client_id_metadata_document_supported, true);
    assert.ok(meta.token_endpoint_auth_methods_supported?.includes("private_key_jwt"));
    assert.ok(meta.token_endpoint_auth_signing_alg_values_supported?.includes("ES256"));
    assert.ok(meta.token_endpoint_auth_signing_alg_values_supported?.includes("EdDSA"));

    const ssrfTargets = [
      "https://127.0.0.1/client.json",
      "https://169.254.169.254/latest/meta-data",
      "https://10.0.0.1/client.json",
      "https://192.168.1.1/client.json",
      "https://localhost/client.json",
    ];
    for (const url of ssrfTargets) {
      await assert.rejects(() => assertSafePublicHttpsUrl(url), /SSRF/);
    }

    // Valid CIMD document (public "none") passes validation
    const validDoc = validateCimdDocument("https://grok.com/oauth/client.json", {
      client_id: "https://grok.com/oauth/client.json",
      client_name: "Grok",
      redirect_uris: ["https://grok.com/connectors/oauth/callback"],
      token_endpoint_auth_method: "none",
    });
    assert.equal(validDoc.client_name, "Grok");

    // Valid ChatGPT-style CIMD document with private_key_jwt + jwks_uri passes validation
    const chatgptDoc = validateCimdDocument("https://chatgpt.com/oauth/client.json", {
      client_id: "https://chatgpt.com/oauth/client.json",
      client_name: "ChatGPT",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "private_key_jwt",
      jwks_uri: "https://chatgpt.com/.well-known/jwks.json",
    });
    assert.equal(chatgptDoc.token_endpoint_auth_method, "private_key_jwt");
    assert.equal(chatgptDoc.jwks_uri, "https://chatgpt.com/.well-known/jwks.json");

    // private_key_jwt without jwks_uri or jwks rejected
    assert.throws(
      () =>
        validateCimdDocument("https://chatgpt.com/oauth/client.json", {
          client_id: "https://chatgpt.com/oauth/client.json",
          redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
          token_endpoint_auth_method: "private_key_jwt",
        }),
      /must declare 'jwks_uri' or inline 'jwks'/,
    );

    // Mismatched client_id rejected
    assert.throws(
      () =>
        validateCimdDocument("https://grok.com/oauth/client.json", {
          client_id: "https://evil.example/client.json",
          redirect_uris: ["https://grok.com/connectors/oauth/callback"],
        }),
      /does not exactly match/,
    );
  });

  it("verifies RFC 7523 private_key_jwt client_assertion (ES256 & EdDSA) for CIMD clients", async () => {
    const clientId = "https://chatgpt.com/oauth/cimd-test.json";
    const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";

    // Generate EC P-256 (ES256) and Ed25519 (EdDSA) keypairs + an attacker keypair
    const ecPair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const edPair = crypto.generateKeyPairSync("ed25519");
    const wrongEcPair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

    const ecJwk = {
      ...(ecPair.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      kid: "ec-key-1",
      use: "sig",
      alg: "ES256",
    };
    const edJwk = {
      ...(edPair.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      kid: "ed-key-1",
      use: "sig",
      alg: "EdDSA",
    };

    db.insert(oauthClients)
      .values({
        clientId,
        clientSecretHash: null,
        clientName: "ChatGPT",
        redirectUrisJson: JSON.stringify([redirectUri]),
        grantTypesJson: JSON.stringify(["authorization_code", "refresh_token"]),
        responseTypesJson: JSON.stringify(["code"]),
        tokenEndpointAuthMethod: "private_key_jwt",
        jwksUri: null,
        jwksJson: JSON.stringify({ keys: [ecJwk, edJwk] }),
        scope: "mcp:read mcp:write",
        createdAt: Date.now(),
      })
      .run();

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");

    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { redirect: "manual" },
    );
    assert.equal(authRes.status, 302);
    const consentId = new URL(authRes.headers.get("location")!, baseUrl).searchParams.get("id");
    assert.ok(consentId);

    const decision = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          consentId,
          approved: true,
          scopes: ["mcp:read"],
          allowedServerIds: ["srv_local"],
        }),
      })
    ).json()) as { redirectTo: string };
    const code = new URL(decision.redirectTo).searchParams.get("code")!;
    assert.ok(code);

    // 1. Missing client_assertion -> rejected with invalid_client
    const missingAssertion = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: verifier,
      }),
    });
    assert.equal(missingAssertion.status, 400);
    assert.equal(((await missingAssertion.json()) as { error: string }).error, "invalid_client");

    // 2. Wrong-key signed assertion -> rejected
    const wrongSigJwt = jwt.sign(
      { iss: clientId, sub: clientId, aud: "http://127.0.0.1:0/oauth/token", jti: "jti-1" },
      wrongEcPair.privateKey,
      { algorithm: "ES256", expiresIn: "60s", keyid: "ec-key-1" },
    );
    const wrongKeyRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
        client_assertion_type: JWT_BEARER_ASSERTION_TYPE,
        client_assertion: wrongSigJwt,
      }),
    });
    assert.equal(wrongKeyRes.status, 400);

    // 3. Wrong audience (cross-host replay attempt) -> rejected
    const badAudJwt = jwt.sign(
      { iss: clientId, sub: clientId, aud: "https://evil.example.com/oauth/token", jti: "jti-2" },
      ecPair.privateKey,
      { algorithm: "ES256", expiresIn: "60s", keyid: "ec-key-1" },
    );
    const badAudRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
        client_assertion_type: JWT_BEARER_ASSERTION_TYPE,
        client_assertion: badAudJwt,
      }),
    });
    assert.equal(badAudRes.status, 400);

    // 4. Valid ES256 client_assertion (without explicit client_id in body) -> succeeds!
    const validEs256Jwt = jwt.sign(
      { iss: clientId, sub: clientId, aud: "http://127.0.0.1:0/oauth/token", jti: "jti-3" },
      ecPair.privateKey,
      { algorithm: "ES256", expiresIn: "60s", keyid: "ec-key-1" },
    );
    const okTokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
        client_assertion_type: JWT_BEARER_ASSERTION_TYPE,
        client_assertion: validEs256Jwt,
      }),
    });
    assert.equal(okTokenRes.status, 200);
    const tok = (await okTokenRes.json()) as { access_token: string; refresh_token: string };
    assert.ok(tok.access_token.startsWith("amcp_at_"));
    assert.ok(tok.refresh_token.startsWith("amcp_rt_"));

    // 5. Valid EdDSA (Ed25519) client_assertion on refresh_token grant -> succeeds!
    const nowSec = Math.floor(Date.now() / 1000);
    const edHeader = Buffer.from(
      JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: "ed-key-1" }),
    ).toString("base64url");
    const edPayload = Buffer.from(
      JSON.stringify({
        iss: clientId,
        sub: clientId,
        aud: "http://127.0.0.1:0",
        jti: "jti-4",
        iat: nowSec,
        exp: nowSec + 60,
      }),
    ).toString("base64url");
    const edSig = crypto
      .sign(null, Buffer.from(`${edHeader}.${edPayload}`, "ascii"), edPair.privateKey)
      .toString("base64url");
    const validEdJwt = `${edHeader}.${edPayload}.${edSig}`;

    const refreshRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tok.refresh_token,
        client_assertion_type: JWT_BEARER_ASSERTION_TYPE,
        client_assertion: validEdJwt,
      }),
    });
    assert.equal(refreshRes.status, 200);
    const tok2 = (await refreshRes.json()) as { access_token: string; refresh_token: string };
    assert.ok(tok2.access_token.startsWith("amcp_at_"));

    // 6. Replaying the exact same jti (jti-4) on next refresh -> rejected as replay!
    const replayJtiRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tok2.refresh_token,
        client_assertion_type: JWT_BEARER_ASSERTION_TYPE,
        client_assertion: validEdJwt,
      }),
    });
    assert.equal(replayJtiRes.status, 400);
    assert.equal(((await replayJtiRes.json()) as { error: string }).error, "invalid_client");
  });

  it("restores cached mcp_cli_* public client_ids after DB rebuild while rejecting unknown formats", async () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const cachedClientId = "mcp_cli_aabbccddeeff001122334455";
    const geminiRedirect = "https://oauth-redirect.googleusercontent.com/r/cached";

    const okRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cachedClientId}&redirect_uri=${encodeURIComponent(geminiRedirect)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { redirect: "manual" },
    );
    assert.equal(okRes.status, 302);
    const consentId = new URL(okRes.headers.get("location")!, baseUrl).searchParams.get("id");
    assert.ok(consentId);

    const consent = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/${consentId}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as { clientName: string; redirectUri: string };
    assert.equal(consent.clientName, "Gemini (Google)");
    assert.equal(consent.redirectUri, geminiRedirect);

    // Arbitrary non-mcp_cli client_id still rejected
    const badRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=random_unknown_id&redirect_uri=${encodeURIComponent(geminiRedirect)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { redirect: "manual" },
    );
    assert.equal(badRes.status, 400);
  });

  it("prevents RFC 8707 resource upgrade from /mcp-readonly to /mcp at /oauth/token", async () => {
    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "ReadonlyTest",
          redirect_uris: ["http://127.0.0.1:9999/cb"],
        }),
      })
    ).json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");

    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9999/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent(`${baseUrl}/mcp-readonly`)}`,
      { redirect: "manual" },
    );
    const consentId = new URL(authRes.headers.get("location")!, baseUrl).searchParams.get("id");

    const decision = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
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

    // Attempt to upgrade resource from /mcp-readonly -> /mcp at token exchange
    const upgradeRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/cb",
        client_id: cli.client_id,
        code_verifier: verifier,
        resource: `${baseUrl}/mcp`,
      }),
    });
    assert.equal(upgradeRes.status, 400);
  });

  it("enforces client_secret verification for confidential clients and detects refresh token replay", async () => {
    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "ConfidentialClient",
          redirect_uris: ["http://127.0.0.1:9999/cb"],
          token_endpoint_auth_method: "client_secret_basic",
        }),
      })
    ).json()) as { client_id: string; client_secret: string };

    assert.ok(cli.client_secret);

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");

    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9999/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { redirect: "manual" },
    );
    const consentId = new URL(authRes.headers.get("location")!, baseUrl).searchParams.get("id");

    const decision = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          consentId,
          approved: true,
          scopes: ["mcp:read"],
          allowedServerIds: ["srv_local"],
        }),
      })
    ).json()) as { redirectTo: string };
    const code = new URL(decision.redirectTo).searchParams.get("code")!;

    // Wrong client_secret must be rejected
    const badSecRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${cli.client_id}:wrong_secret`).toString("base64")}`,
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/cb",
        code_verifier: verifier,
      }),
    });
    assert.equal(badSecRes.status, 400);

    // Valid client_secret_basic succeeds
    const goodRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${cli.client_id}:${cli.client_secret}`).toString("base64")}`,
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/cb",
        code_verifier: verifier,
      }),
    });
    assert.equal(goodRes.status, 200);
    const tok1 = (await goodRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    // Rotate refresh token once -> succeeds
    const rotRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${cli.client_id}:${cli.client_secret}`).toString("base64")}`,
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tok1.refresh_token,
      }),
    });
    assert.equal(rotRes.status, 200);
    const tok2 = (await rotRes.json()) as { access_token: string };

    // Replay old refresh token -> rejected AND revokes tok2
    const replayRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${cli.client_id}:${cli.client_secret}`).toString("base64")}`,
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tok1.refresh_token,
      }),
    });
    assert.equal(replayRes.status, 400);

    // tok2 must now be revoked
    const revokedCheck = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${tok2.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    assert.equal(revokedCheck.status, 401);
  });

  it("sets anti-clickjacking headers and rejects cross-origin cookie mutations", async () => {
    const res = await fetch(`${baseUrl}/api/v1/health/ready`, {
      headers: { Origin: "https://evil.attacker.example" },
    });
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-powered-by"), null);
    assert.match(res.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
    assert.equal(res.headers.get("access-control-allow-origin"), null);

    // Cross-origin cookie mutation must be blocked with 403
    const csrfRes = await fetch(`${baseUrl}/api/v1/servers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.attacker.example",
        Cookie: `privatemcp_session=${adminToken}`,
      },
      body: JSON.stringify({ name: "csrf-srv", driver: "local" }),
    });
    assert.equal(csrfRes.status, 403);
  });

  it("enforces ADMIN RBAC on server management endpoints", async () => {
    const forbidden = await fetch(`${baseUrl}/api/v1/servers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({ name: "op-srv", driver: "local" }),
    });
    assert.equal(forbidden.status, 403);
  });

  it("sets Cache-Control: no-store on /mcp/:slug and prunes stale unused DCR clients", async () => {
    const res = await fetch(`${baseUrl}/mcp/server-ops`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get("cache-control"), "no-store");

    // Insert an old unused DCR client (>8 days old) and verify pruning removes it
    const staleId = "mcp_cli_111122223333444455556666";
    db.insert(oauthClients)
      .values({
        clientId: staleId,
        clientSecretHash: null,
        clientName: "Stale Bot Client",
        redirectUrisJson: JSON.stringify(["https://bot.example/cb"]),
        grantTypesJson: JSON.stringify(["authorization_code"]),
        responseTypesJson: JSON.stringify(["code"]),
        tokenEndpointAuthMethod: "none",
        scope: "mcp:read",
        createdAt: Date.now() - 8 * 24 * 60 * 60 * 1000,
      })
      .run();

    const pruned = OAuthService.pruneStaleDcrClients();
    assert.ok(pruned >= 1);
    const remaining = OAuthService.listClients().some(
      (c) => c.clientId === staleId,
    );
    assert.equal(remaining, false);
  });

  it("strips sensitive server secrets from LocalServerDriver child env", async () => {
    const driver = new LocalServerDriver();
    const res = await driver.exec(
      'printf "%s|%s|%s" "${JWT_SECRET:-}" "${ENCRYPTION_KEY:-}" "${METRICS_API_KEY:-}"',
    );
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout, "||");
  });

  it("exposes aggregate read-only metrics with strict METRICS_API_KEY isolation", async () => {
    // 1. Unauthenticated and wrong key are rejected
    const unauth = await fetch(`${baseUrl}/api/v1/metrics/summary`);
    assert.equal(unauth.status, 401);

    const wrongKey = await fetch(`${baseUrl}/api/v1/metrics/summary`, {
      headers: { "X-API-Key": "wrong-metrics-key" },
    });
    assert.equal(wrongKey.status, 401);

    // 2. MCP API key (pmcp_k_...) is rejected from /api/v1/metrics/summary
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Readonly MCP Key",
        scopes: ["mcp:read"],
        allowedServerIds: ["srv_local"],
        readonlyOnly: true,
      }),
    });
    assert.equal(keyRes.status, 201);
    const { secret: mcpApiKey } = (await keyRes.json()) as { secret: string };

    const mcpKeyDenied = await fetch(`${baseUrl}/api/v1/metrics/summary`, {
      headers: { "X-API-Key": mcpApiKey },
    });
    assert.equal(mcpKeyDenied.status, 401);

    // 3. Dedicated METRICS_API_KEY works via X-API-Key and Authorization: Bearer
    const viaHeader = await fetch(`${baseUrl}/api/v1/metrics/summary`, {
      headers: { "X-API-Key": "test-metrics-secret-key-1234567890" },
    });
    assert.equal(viaHeader.status, 200);
    const metrics = (await viaHeader.json()) as {
      status: string;
      tools: { total: number; readonly: number; mutating: number };
      providers: { total: number; online: number };
      credentials: { active: number };
      calls: { total: number; successRate: number };
      recentLogs?: unknown;
    };
    assert.equal(metrics.status, "ok");
    assert.ok(metrics.tools.total > 0);
    assert.equal(
      metrics.tools.readonly + metrics.tools.mutating,
      metrics.tools.total,
    );
    assert.ok(metrics.providers.total >= 1);
    assert.equal(metrics.recentLogs, undefined);

    const viaBearer = await fetch(`${baseUrl}/api/v1/metrics/summary`, {
      headers: { Authorization: "Bearer test-metrics-secret-key-1234567890" },
    });
    assert.equal(viaBearer.status, 200);

    // 4. Dashboard session also works for in-browser inspection
    const viaDash = await fetch(`${baseUrl}/api/v1/metrics/summary`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(viaDash.status, 200);

    // 5. METRICS_API_KEY CANNOT access admin APIs or MCP endpoints
    const adminBlocked = await fetch(`${baseUrl}/api/v1/servers`, {
      headers: { "X-API-Key": "test-metrics-secret-key-1234567890" },
    });
    assert.equal(adminBlocked.status, 401);

    const mcpBlocked = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "X-API-Key": "test-metrics-secret-key-1234567890",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(mcpBlocked.status, 401);
  });

  it("rejects malformed X-Forwarded-Host authority/port injection on custom domain middleware", async () => {
    const injected = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`, {
      headers: {
        "X-Forwarded-Host": "ops-mcp.example.com:443@evil.attacker.tld",
      },
    });
    assert.equal(injected.status, 400);
    const body = (await injected.json()) as { error: string };
    assert.equal(body.error, "INVALID_HOST");

    // Non-numeric port also rejected
    const badPort = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`, {
      headers: {
        "X-Forwarded-Host": "ops-mcp.example.com:notaport",
      },
    });
    assert.equal(badPort.status, 400);
  });

  it("blocks upstream HTTP redirects and cross-origin SSE targets in createHeaderInjectingFetch", async () => {
    // Spawn a local redirect server (simulating a compromised server returning 302)
    const redirector = http.createServer((_req, res) => {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
    });
    await new Promise<void>((resolve) =>
      redirector.listen(0, "127.0.0.1", () => resolve()),
    );
    const rAddr = redirector.address();
    if (!rAddr || typeof rAddr === "string") throw new Error("bind failed");
    const rUrl = `http://127.0.0.1:${rAddr.port}/mcp`;

    try {
      // Even with allowPrivateNetwork=true, redirect: "error" prevents following 302
      const safeFetchLocal = createHeaderInjectingFetch(
        { Authorization: "Bearer secret-upstream-token" },
        5000,
        true,
        `http://127.0.0.1:${rAddr.port}`,
      );
      await assert.rejects(safeFetchLocal(rUrl, { method: "POST" }));

      // With allowPrivateNetwork=false, cross-origin SSE target is blocked before fetch
      const safeFetchPublic = createHeaderInjectingFetch(
        { Authorization: "Bearer secret-upstream-token" },
        5000,
        false,
        "https://mcp.example.com",
      );
      await assert.rejects(
        safeFetchPublic("https://1.1.1.1/steal", { method: "POST" }),
        /cross-origin/i,
      );
    } finally {
      await new Promise<void>((resolve) => redirector.close(() => resolve()));
    }
  });

  it("prevents client IP spoofing from public peers, resists leftmost XFF spoofing, and bounds rate-limiter memory", () => {
    // 1. Direct public peer -> ignore spoofed CF-Connecting-IP and X-Forwarded-For
    const directPublicReq = {
      socket: { remoteAddress: "8.8.8.8" },
      headers: {
        "cf-connecting-ip": "1.2.3.4",
        "x-real-ip": "5.6.7.8",
        "x-forwarded-for": "9.9.9.9",
      },
      ip: "8.8.8.8",
    } as never;
    assert.equal(extractClientIp(directPublicReq), "8.8.8.8");

    // 2. Private proxy peer with attacker-spoofed leftmost XFF -> picks rightmost public IP
    const spoofedXffReq = {
      socket: { remoteAddress: "10.42.2.0" },
      headers: {
        "x-forwarded-for": "1.1.1.1, 198.51.100.55, 10.0.0.5",
      },
      ip: "10.42.2.0",
    } as never;
    assert.equal(extractClientIp(spoofedXffReq), "198.51.100.55");

    // 3. Invalid non-IP garbage header is ignored
    const garbageReq = {
      socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "cf-connecting-ip": "not-an-ip-spoof-string",
        "x-real-ip": "also-garbage",
      },
      ip: "127.0.0.1",
    } as never;
    assert.equal(extractClientIp(garbageReq), "127.0.0.1");

    // 4. Rate limiter caps memory cleanly when flooded with unique keys
    const limiter = createRateLimiter({
      windowMs: 60_000,
      maxRequests: 5,
      keyPrefix: "bounded_test",
      maxBuckets: 3,
      keyGenerator: (r) => String((r as { testKey?: string }).testKey),
    });
    for (let i = 0; i < 10; i++) {
      let called = false;
      limiter(
        { testKey: `k${i}` } as never,
        { setHeader() {}, status: () => ({ json() {} }) } as never,
        () => {
          called = true;
        },
      );
      assert.equal(called, true);
    }
  });

  it("blocks bracketed/hex IPv6, NAT64, 6to4, Teredo, and benchmarking IPs in SSRF check", () => {
    assert.equal(isPrivateOrReservedIp("[::1]"), true);
    assert.equal(isPrivateOrReservedIp("::ffff:7f00:1"), true);
    assert.equal(isPrivateOrReservedIp("::ffff:a00:1"), true);
    assert.equal(isPrivateOrReservedIp("64:ff9b::10.0.0.1"), true);
    assert.equal(isPrivateOrReservedIp("2002:7f00:0001::1"), true);
    assert.equal(isPrivateOrReservedIp("2001:0:4136:e378::1"), true);
    assert.equal(isPrivateOrReservedIp("198.18.0.1"), true);
    assert.equal(isPrivateOrReservedIp("1.1.1.1"), false);
  });

  it("invalidates previous session JWTs on password change and logout, and prevents unverified OIDC email takeover", async () => {
    // 1. Provision a fresh user session and set a password
    const user = await AuthService.upsertUser({
      sub: "local:session-rev@example.com",
      email: "session-rev@example.com",
      name: "Session Tester",
      provider: "local",
    });
    const oldToken = AuthService.signSessionToken(user);

    // Change password -> oldToken must immediately fail, fresh token must work
    const cpRes = await fetch(`${baseUrl}/api/v1/auth/change-password`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${oldToken}`,
      },
      body: JSON.stringify({
        username: "sessiontester",
        newPassword: "StrongPassword#123",
      }),
    });
    assert.equal(cpRes.status, 200);
    const { token: freshToken } = (await cpRes.json()) as { token: string };
    assert.ok(freshToken);

    const oldCheck = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${oldToken}` },
    });
    assert.equal(oldCheck.status, 401);

    const freshCheck = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${freshToken}` },
    });
    assert.equal(freshCheck.status, 200);

    // Logout -> freshToken must immediately fail
    const logoutRes = await fetch(`${baseUrl}/api/v1/auth/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${freshToken}` },
    });
    assert.equal(logoutRes.status, 200);

    const postLogoutCheck = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${freshToken}` },
    });
    assert.equal(postLogoutCheck.status, 401);

    // 2. Unverified OIDC email MUST NOT link to existing user account
    const unverifiedOidc = await AuthService.upsertUser({
      sub: "oidc:https://idp.example:unverified-attacker",
      email: "session-rev@example.com",
      emailVerified: false,
      name: "Unverified Attacker",
      provider: "OIDC",
    });
    assert.notEqual(unverifiedOidc.id, user.id);

    // 3. Verified OIDC email links cleanly to existing account
    const verifiedOidc = await AuthService.upsertUser({
      sub: "oidc:https://idp.example:verified-owner",
      email: "session-rev@example.com",
      emailVerified: true,
      name: "Session Tester",
      provider: "OIDC",
    });
    assert.equal(verifiedOidc.id, user.id);
  });

  it("enforces strict CSP directives on Dashboard routes", async () => {
    const res = await fetch(`${baseUrl}/api/v1/health/ready`);
    const csp = res.headers.get("content-security-policy") ?? "";
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /object-src 'none'/);
    assert.match(csp, /base-uri 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
  });

  it("sanitizes provider.updated and server.updated audit logs so arbitrary header/env/arg secrets never persist", async () => {
    // 1. Create an HTTP provider and update it with non-standard secret key names
    const createHttp = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "audit-redact-http",
        name: "Audit Redact HTTP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: "http://127.0.0.1:9999/mcp",
        authType: UpstreamAuthType.NONE,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(createHttp.status, 201);
    const httpProvider = (await createHttp.json()) as { id: string };

    const updateHttp = await fetch(
      `${baseUrl}/api/v1/providers/${httpProvider.id}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          name: "Audit Redact HTTP Updated",
          authType: UpstreamAuthType.CUSTOM_HEADERS,
          authSecret: "raw-bearer-value-must-not-leak-001",
          customHeaders: {
            "X-Session-Id": "session-value-must-not-leak-002",
            CF_ACCOUNT: "cf-account-value-must-not-leak-003",
          },
        }),
      },
    );
    assert.equal(updateHttp.status, 200);

    // 2. Create a stdio provider and update it with non-standard env var names and CLI args
    const createStdio = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "audit-redact-stdio",
        name: "Audit Redact Stdio",
        transport: UpstreamTransport.STDIO,
        command: "node",
        args: ["-e", "console.log('ok')"],
      }),
    });
    assert.equal(createStdio.status, 201);
    const stdioProvider = (await createStdio.json()) as { id: string };

    const updateStdio = await fetch(
      `${baseUrl}/api/v1/providers/${stdioProvider.id}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          args: ["--pat=ghp_arg_value_must_not_leak_004"],
          env: {
            GH_PAT: "ghp_env_value_must_not_leak_005",
            CF_ZONE: "cf_zone_value_must_not_leak_006",
          },
        }),
      },
    );
    assert.equal(updateStdio.status, 200);

    const httpAuditRow = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, httpProvider.id))
      .all()
      .find((r) => r.action === "provider.updated");
    assert.ok(httpAuditRow);
    const httpRaw = httpAuditRow.argsJson ?? "";
    assert.equal(httpRaw.includes("raw-bearer-value-must-not-leak-001"), false);
    assert.equal(httpRaw.includes("session-value-must-not-leak-002"), false);
    assert.equal(httpRaw.includes("cf-account-value-must-not-leak-003"), false);
    const httpParsed = JSON.parse(httpRaw) as Record<string, unknown>;
    assert.equal(httpParsed.authSecretUpdated, true);
    assert.deepEqual(httpParsed.customHeaderKeys, ["X-Session-Id", "CF_ACCOUNT"]);
    assert.equal(httpParsed.customHeaders, undefined);
    assert.equal(httpParsed.authSecret, undefined);

    const stdioAuditRow = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, stdioProvider.id))
      .all()
      .find((r) => r.action === "provider.updated");
    assert.ok(stdioAuditRow);
    const stdioRaw = stdioAuditRow.argsJson ?? "";
    assert.equal(stdioRaw.includes("ghp_arg_value_must_not_leak_004"), false);
    assert.equal(stdioRaw.includes("ghp_env_value_must_not_leak_005"), false);
    assert.equal(stdioRaw.includes("cf_zone_value_must_not_leak_006"), false);
    const stdioParsed = JSON.parse(stdioRaw) as Record<string, unknown>;
    assert.deepEqual(stdioParsed.envKeys, ["GH_PAT", "CF_ZONE"]);
    assert.equal(stdioParsed.argsCount, 1);
    assert.equal(stdioParsed.env, undefined);
    assert.equal(stdioParsed.args, undefined);

    // 3. Server update audit redaction
    const srv = ServersService.create({
      name: "Audit Redact SSH",
      driver: ServerDriver.SSH,
      host: "10.0.0.25",
      port: 22,
      username: "ops",
    });
    const patchSrv = await fetch(`${baseUrl}/api/v1/servers/${srv.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        credential: "ssh-password-must-not-leak-007",
        passphrase: "ssh-passphrase-must-not-leak-008",
      }),
    });
    assert.equal(patchSrv.status, 200);
    const srvAuditRow = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, srv.id))
      .all()
      .find((r) => r.action === "server.updated");
    assert.ok(srvAuditRow);
    const srvRaw = srvAuditRow.argsJson ?? "";
    assert.equal(srvRaw.includes("ssh-password-must-not-leak-007"), false);
    assert.equal(srvRaw.includes("ssh-passphrase-must-not-leak-008"), false);
    const srvParsed = JSON.parse(srvRaw) as Record<string, unknown>;
    assert.equal(srvParsed.credentialUpdated, true);
    assert.equal(srvParsed.passphraseUpdated, true);
    assert.equal(srvParsed.credential, undefined);
    assert.equal(srvParsed.passphrase, undefined);

    // Cleanup test records
    await fetch(`${baseUrl}/api/v1/providers/${httpProvider.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    await fetch(`${baseUrl}/api/v1/providers/${stdioProvider.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    ServersService.remove(srv.id);
  });

  it("blocks DNS rebinding TOCTOU at TCP connect time via pinned undici lookup", async () => {
    let hitLocalServer = false;
    const localTarget = http.createServer((_req, res) => {
      hitLocalServer = true;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ secret: "should-never-be-reached" }));
    });
    await new Promise<void>((resolve) =>
      localTarget.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = localTarget.address();
    if (!addr || typeof addr === "string") throw new Error("bind failed");

    // Simulate a DNS rebinding server: lookup #1 returns public IP, lookup #2 returns 127.0.0.1
    let dnsCalls = 0;
    const rebindingLookup = async () => {
      dnsCalls += 1;
      if (dnsCalls === 1) {
        return [{ address: "93.184.216.34", family: 4 }];
      }
      return [{ address: "127.0.0.1", family: 4 }];
    };

    const rebindingAgent = createSsrfProtectedAgent(rebindingLookup);
    const mixedAgent = createSsrfProtectedAgent(async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ]);

    try {
      // Pre-flight check sees lookup #1 (public IP) and succeeds
      await assertSafeUpstreamUrl(
        "https://rebind.example.test/mcp",
        false,
        rebindingLookup,
      );
      assert.equal(dnsCalls, 1);

      // Actual fetch triggers lookup #2 (rebound to 127.0.0.1) inside connect.lookup -> blocked!
      await assert.rejects(
        () =>
          ssrfSafeFetch(
            `http://rebind.example.test:${addr.port}/mcp`,
            { method: "GET" },
            rebindingAgent,
          ),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === "SSRF_BLOCKED",
      );
      assert.equal(dnsCalls, 2);
      assert.equal(hitLocalServer, false);

      // Mixed public + private A/AAAA answer is also blocked before socket dial
      await assert.rejects(
        () =>
          ssrfSafeFetch(
            `http://mixed.example.test:${addr.port}/mcp`,
            { method: "GET" },
            mixedAgent,
          ),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === "SSRF_BLOCKED",
      );
      assert.equal(hitLocalServer, false);

      // Direct createSsrfLookup verification for both all=true (Node autoSelectFamily) and single mode
      const publicLookup = createSsrfLookup(async () => [
        { address: "93.184.216.34", family: 4 },
      ]);
      const allAddresses = await new Promise<
        Array<{ address: string; family: number }>
      >((resolve, reject) => {
        publicLookup("public.example.test", { all: true }, (err, addrs) => {
          if (err) reject(err);
          else
            resolve(
              addrs as unknown as Array<{ address: string; family: number }>,
            );
        });
      });
      assert.deepEqual(allAddresses, [{ address: "93.184.216.34", family: 4 }]);

      const singleAddress = await new Promise<{
        address: string;
        family: number;
      }>((resolve, reject) => {
        publicLookup("public.example.test", { family: 4 }, (err, a, f) => {
          if (err) reject(err);
          else resolve({ address: String(a), family: Number(f) });
        });
      });
      assert.deepEqual(singleAddress, { address: "93.184.216.34", family: 4 });

      // Numeric family overload of net.LookupFunction
      const numericFamilyAddr = await new Promise<{
        address: string;
        family: number;
      }>((resolve, reject) => {
        publicLookup(
          "public.example.test",
          4 as unknown as { family: number },
          (err, a, f) => {
            if (err) reject(err);
            else resolve({ address: String(a), family: Number(f) });
          },
        );
      });
      assert.deepEqual(numericFamilyAddr, {
        address: "93.184.216.34",
        family: 4,
      });

      // Trailing-dot local FQDNs must be rejected before DNS lookup
      for (const localUrl of [
        "https://localhost./mcp",
        "https://service.internal./mcp",
        "https://printer.local./mcp",
      ]) {
        await assert.rejects(
          () => assertSafeUpstreamUrl(localUrl, false),
          (err: unknown) =>
            err instanceof Error &&
            (err as { code?: string }).code === "SSRF_BLOCKED",
        );
      }
    } finally {
      await rebindingAgent.close();
      await mixedAgent.close();
      await new Promise<void>((resolve) => localTarget.close(() => resolve()));
    }
  });

  it("encrypts file_revisions.previous_content at rest via AES-256-GCM while reading legacy plaintext rows", () => {
    const secretContent =
      "DATABASE_URL=postgres://user:super-secret-db-pass@db/app\nAPI_TOKEN=tok_live_987654321\n";
    const revId = RevisionsService.createSnapshot({
      serverId: "srv_local",
      path: "/opt/app/.env",
      previousContent: secretContent,
      operation: "edit_file",
    });
    assert.ok(revId);

    // Raw SQLite row MUST be encrypted and MUST NOT contain plaintext secrets
    const rawRow = db
      .select()
      .from(fileRevisions)
      .where(eq(fileRevisions.id, revId))
      .get();
    assert.ok(rawRow);
    assert.ok(rawRow.previousContent.startsWith(ENCRYPTED_REVISION_PREFIX));
    assert.equal(rawRow.previousContent.includes("super-secret-db-pass"), false);
    assert.equal(rawRow.previousContent.includes("tok_live_987654321"), false);
    assert.equal(rawRow.bytesBefore, Buffer.byteLength(secretContent, "utf8"));

    // RevisionsService.getById decrypts transparently back to exact original plaintext
    const restored = RevisionsService.getById(revId);
    assert.equal(restored.previousContent, secretContent);

    // Legacy unencrypted row still reads cleanly for backward compatibility
    const legacyId = "rev_legacy_plaintext_compat";
    const legacyPlain = "LEGACY_KEY=legacy-plain-value\n";
    db.insert(fileRevisions)
      .values({
        id: legacyId,
        serverId: "srv_local",
        path: "/opt/app/legacy.conf",
        previousContent: legacyPlain,
        bytesBefore: Buffer.byteLength(legacyPlain, "utf8"),
        operation: "write_file",
        createdAt: Date.now(),
      })
      .run();

    const legacyRestored = RevisionsService.getById(legacyId);
    assert.equal(legacyRestored.previousContent, legacyPlain);
  });

  it("resolves symlinks (including dangling and SSH/SFTP symlinks) before enforcing path guardrails", async () => {
    const tmpRoot = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "pmcp-symlink-sec-")),
    );
    const allowedDir = path.join(tmpRoot, "allowed");
    const blockedSubdir = path.join(allowedDir, "blocked");
    const outsideDir = path.join(tmpRoot, "outside");
    const outsideSubDir = path.join(outsideDir, "sub");

    await fs.mkdir(blockedSubdir, { recursive: true });
    await fs.mkdir(outsideSubDir, { recursive: true });

    const outsideSecretPath = path.join(outsideDir, "secret.txt");
    const blockedFilePath = path.join(blockedSubdir, "blocked.txt");
    const validFilePath = path.join(allowedDir, "valid.txt");
    await fs.writeFile(outsideSecretPath, "TOP_SECRET_OUTSIDE\n", "utf8");
    await fs.writeFile(blockedFilePath, "TOP_SECRET_BLOCKED\n", "utf8");
    await fs.writeFile(validFilePath, "hello-world\n", "utf8");

    const linkToOutside = path.join(allowedDir, "link_outside.txt");
    const linkToBlocked = path.join(allowedDir, "link_blocked.txt");
    const linkDirOutside = path.join(allowedDir, "link_outside_dir");
    const linkDirOutsideSub = path.join(allowedDir, "link_outside_sub");
    const danglingOutside = path.join(allowedDir, "dangling_outside.txt");
    const danglingTarget = path.join(outsideDir, "should-not-exist.txt");
    const relDanglingInOutsideSub = path.join(outsideSubDir, "rel_dangling.txt");

    await fs.symlink(outsideSecretPath, linkToOutside);
    await fs.symlink(blockedFilePath, linkToBlocked);
    await fs.symlink(outsideDir, linkDirOutside);
    await fs.symlink(outsideSubDir, linkDirOutsideSub);
    await fs.symlink(danglingTarget, danglingOutside);
    await fs.symlink("../rel-target.txt", relDanglingInOutsideSub);

    const guardedSrv = ServersService.create({
      name: "Symlink Guarded Local",
      driver: ServerDriver.LOCAL,
      guardrailsEnabled: true,
      allowedPaths: [allowedDir],
      blockedPaths: [blockedSubdir],
    });

    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Symlink Test Key",
        scopes: ["mcp:read", "mcp:write"],
        allowedServerIds: [guardedSrv.id],
        readonlyOnly: false,
      }),
    });
    assert.equal(keyRes.status, 201);
    const { secret: apiKey } = (await keyRes.json()) as { secret: string };

    const callMcpTool = async (
      name: string,
      args: Record<string, unknown>,
    ): Promise<{ isError: boolean; text: string }> => {
      const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      const raw = await res.text();
      const ct = res.headers.get("content-type") ?? "";
      const jsonStr = ct.includes("text/event-stream")
        ? raw
            .split("\n")
            .filter((l) => l.startsWith("data: "))
            .map((l) => l.slice(6))
            .join("")
        : raw;
      const parsed = JSON.parse(jsonStr) as {
        result?: {
          isError?: boolean;
          content?: Array<{ text?: string }>;
        };
      };
      return {
        isError: Boolean(parsed.result?.isError),
        text: parsed.result?.content?.[0]?.text ?? "",
      };
    };

    try {
      // 1. Reading symlinks pointing outside allowedPaths or into blockedPaths -> DENIED
      const r1 = await callMcpTool("read_file", {
        server_id: guardedSrv.id,
        path: linkToOutside,
      });
      assert.equal(r1.isError, true);
      assert.match(r1.text, /Access denied by server guardrail/i);

      const r2 = await callMcpTool("read_file", {
        server_id: guardedSrv.id,
        path: linkToBlocked,
      });
      assert.equal(r2.isError, true);
      assert.match(r2.text, /Access denied by server guardrail/i);

      // 2. Directory operations through symlinked directory -> DENIED
      for (const [tool, extra] of [
        ["list_dir", {}],
        ["find_files", { pattern: "*.txt" }],
        ["search_files", { pattern: "SECRET" }],
      ] as const) {
        const res = await callMcpTool(tool, {
          server_id: guardedSrv.id,
          path: linkDirOutside,
          ...extra,
        });
        assert.equal(res.isError, true, `${tool} on symlink dir must fail`);
        assert.match(res.text, /Access denied by server guardrail/i);
      }

      // 3. Writing through a dangling symlink or symlinked parent dir -> DENIED & target not created
      const wDangling = await callMcpTool("write_file", {
        server_id: guardedSrv.id,
        path: danglingOutside,
        content: "escaped!",
      });
      assert.equal(wDangling.isError, true);
      assert.match(wDangling.text, /Access denied by server guardrail/i);
      await assert.rejects(() => fs.access(danglingTarget));

      const wNested = await callMcpTool("write_file", {
        server_id: guardedSrv.id,
        path: path.join(linkDirOutside, "sub", "nested.txt"),
        content: "escaped!",
      });
      assert.equal(wNested.isError, true);
      assert.match(wNested.text, /Access denied by server guardrail/i);

      // Relative dangling symlink inside a symlinked parent dir must resolve against
      // canonical parent (/outside/sub -> /outside/rel-target.txt), NOT /allowed/rel-target.txt
      const wRelDangling = await callMcpTool("write_file", {
        server_id: guardedSrv.id,
        path: path.join(linkDirOutsideSub, "rel_dangling.txt"),
        content: "escaped!",
      });
      assert.equal(wRelDangling.isError, true);
      assert.match(wRelDangling.text, /Access denied by server guardrail/i);
      await assert.rejects(() =>
        fs.access(path.join(allowedDir, "rel-target.txt")),
      );
      await assert.rejects(() =>
        fs.access(path.join(outsideDir, "rel-target.txt")),
      );

      // 4. Editing, moving, transferring through symlinks -> DENIED
      const e1 = await callMcpTool("edit_file", {
        server_id: guardedSrv.id,
        path: linkToOutside,
        old_text: "TOP_SECRET_OUTSIDE",
        new_text: "HACKED",
      });
      assert.equal(e1.isError, true);
      assert.equal(
        await fs.readFile(outsideSecretPath, "utf8"),
        "TOP_SECRET_OUTSIDE\n",
      );

      const m1 = await callMcpTool("move_file", {
        server_id: guardedSrv.id,
        source_path: linkToOutside,
        target_path: path.join(allowedDir, "moved.txt"),
      });
      assert.equal(m1.isError, true);

      const t1 = await callMcpTool("transfer_file", {
        source_server_id: guardedSrv.id,
        source_path: linkToOutside,
        target_server_id: guardedSrv.id,
        target_path: path.join(allowedDir, "copied.txt"),
      });
      assert.equal(t1.isError, true);

      // 5. Deleting a file INSIDE a symlinked directory -> DENIED
      const dDirLink = await callMcpTool("delete_file", {
        server_id: guardedSrv.id,
        path: path.join(linkDirOutside, "secret.txt"),
      });
      assert.equal(dDirLink.isError, true);
      assert.equal(
        await fs.readFile(outsideSecretPath, "utf8"),
        "TOP_SECRET_OUTSIDE\n",
      );

      // 6. Deleting a symlink directly inside allowedDir removes ONLY the link
      // (preserves outside target AND does NOT snapshot target contents)
      const dLink = await callMcpTool("delete_file", {
        server_id: guardedSrv.id,
        path: linkToOutside,
      });
      assert.equal(dLink.isError, false);
      const dLinkBody = JSON.parse(dLink.text) as {
        ok: boolean;
        revisionId: string | null;
      };
      assert.equal(dLinkBody.ok, true);
      assert.equal(dLinkBody.revisionId, null);
      await assert.rejects(() => fs.lstat(linkToOutside));
      assert.equal(
        await fs.readFile(outsideSecretPath, "utf8"),
        "TOP_SECRET_OUTSIDE\n",
      );

      // 7. Legitimate regular file inside allowedDir still works & creates encrypted revision
      const okEdit = await callMcpTool("edit_file", {
        server_id: guardedSrv.id,
        path: validFilePath,
        old_text: "hello-world",
        new_text: "hello-secure",
      });
      assert.equal(okEdit.isError, false);
      const okEditBody = JSON.parse(okEdit.text) as {
        revisionId: string | null;
      };
      assert.ok(okEditBody.revisionId);
      const revRow = db
        .select()
        .from(fileRevisions)
        .where(eq(fileRevisions.id, okEditBody.revisionId))
        .get();
      assert.ok(revRow?.previousContent.startsWith(ENCRYPTED_REVISION_PREFIX));

      // 8. SSH/SFTP canonical symlink resolution unit verification (mock SFTP fs)
      const mockLinks = new Map<string, string>([
        ["/opt/app/link_etc", "/etc/shadow"],
        ["/opt/app/dangling_etc", "/etc/cron.d/pwn"],
        ["/opt/app/dir_link", "/etc"],
        ["/opt/app/sub_link", "/etc/sub"],
        ["/opt/app/sub_link/rel_dangling", "../target.conf"],
        ["/etc/sub/rel_dangling", "../target.conf"],
        ["/opt/app/loop_a", "/opt/app/loop_b"],
        ["/opt/app/loop_b", "/opt/app/loop_a"],
      ]);
      const mockExisting = new Set<string>([
        "/",
        "/home",
        "/home/ops",
        "/opt",
        "/opt/app",
        "/opt/app/real.conf",
        "/etc",
        "/etc/sub",
        "/etc/shadow",
        "/etc/cron.d",
      ]);
      const enoent = (p: string) =>
        Object.assign(new Error(`No such file: ${p}`), { code: 2 });

      const mockSftp = {
        realpath(
          p: string,
          cb: (err: Error | undefined, absPath: string) => void,
        ) {
          if (p === ".") {
            cb(undefined, "/home/ops");
            return;
          }
          if (mockLinks.has(p)) {
            const target = mockLinks.get(p)!;
            if (mockExisting.has(target)) {
              cb(undefined, target);
              return;
            }
            cb(enoent(p), "");
            return;
          }
          if (p.startsWith("/opt/app/dir_link/")) {
            const remapped = `/etc/${p.slice("/opt/app/dir_link/".length)}`;
            if (mockExisting.has(remapped)) {
              cb(undefined, remapped);
              return;
            }
            cb(enoent(p), "");
            return;
          }
          if (mockExisting.has(p)) {
            cb(undefined, p);
            return;
          }
          cb(enoent(p), "");
        },
        lstat(
          p: string,
          cb: (
            err: Error | undefined,
            stats: { isSymbolicLink(): boolean },
          ) => void,
        ) {
          if (mockLinks.has(p)) {
            cb(undefined, { isSymbolicLink: () => true });
            return;
          }
          if (mockExisting.has(p)) {
            cb(undefined, { isSymbolicLink: () => false });
            return;
          }
          cb(enoent(p), { isSymbolicLink: () => false });
        },
        readlink(
          p: string,
          cb: (err: Error | undefined, target: string) => void,
        ) {
          const target = mockLinks.get(p);
          if (!target) {
            cb(enoent(p), "");
            return;
          }
          cb(undefined, target);
        },
      };

      assert.equal(
        await resolveSftpCanonicalPath(mockSftp, "/opt/app/link_etc", true),
        "/etc/shadow",
      );
      assert.equal(
        await resolveSftpCanonicalPath(mockSftp, "/opt/app/link_etc", false),
        "/opt/app/link_etc",
      );
      assert.equal(
        await resolveSftpCanonicalPath(mockSftp, "/opt/app/dangling_etc", true),
        "/etc/cron.d/pwn",
      );
      assert.equal(
        await resolveSftpCanonicalPath(
          mockSftp,
          "/opt/app/dir_link/sub/new.conf",
          true,
        ),
        "/etc/sub/new.conf",
      );
      assert.equal(
        await resolveSftpCanonicalPath(
          mockSftp,
          "/opt/app/dir_link/shadow",
          false,
        ),
        "/etc/shadow",
      );
      assert.equal(
        await resolveSftpCanonicalPath(
          mockSftp,
          "/opt/app/sub_link/rel_dangling",
          true,
        ),
        "/etc/target.conf",
      );
      assert.equal(
        await resolveSftpCanonicalPath(mockSftp, "~/notes.txt", true),
        "/home/ops/notes.txt",
      );
      await assert.rejects(
        () => resolveSftpCanonicalPath(mockSftp, "/opt/app/loop_a", true),
        /Too many levels of symbolic links/i,
      );

      // Verify PolicyService.assertRealPathAllowed blocks SFTP symlink escapes
      const sshPolicyServer = {
        ...guardedSrv,
        allowedPaths: ["/opt/app"],
        blockedPaths: ["/etc/shadow"],
      };
      const mockSftpExecutor = {
        resolveRealPath: (
          targetPath: string,
          options?: { followFinalSymlink?: boolean },
        ) =>
          resolveSftpCanonicalPath(
            mockSftp,
            targetPath,
            options?.followFinalSymlink ?? true,
          ),
      };
      await assert.rejects(
        () =>
          PolicyService.assertRealPathAllowed(
            sshPolicyServer,
            mockSftpExecutor,
            "/opt/app/dangling_etc",
          ),
        /Access denied by server guardrail/i,
      );
      assert.equal(
        await PolicyService.assertRealPathAllowed(
          sshPolicyServer,
          mockSftpExecutor,
          "/opt/app/real.conf",
        ),
        "/opt/app/real.conf",
      );
    } finally {
      ServersService.remove(guardedSrv.id);
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });
});
