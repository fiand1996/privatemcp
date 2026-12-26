import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import jwt from "jsonwebtoken";

process.env.DATABASE_URL = ":memory:";
process.env.JWT_SECRET = "test-secret-jwt-123456789012345678901234567890";
process.env.ENCRYPTION_KEY = "test-secret-enc-123456789012345678901234567890";
process.env.METRICS_API_KEY = "test-metrics-secret-key-1234567890";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { oauthClients } = await import(
  "../src/features/oauth/schema/oauth.schema.js"
);
const { OAuthService } = await import(
  "../src/features/oauth/service/oauth.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { LocalServerDriver } = await import(
  "../src/features/servers/drivers/local.driver.js"
);
const {
  assertSafePublicHttpsUrl,
  isPrivateOrReservedIp,
  JWT_BEARER_ASSERTION_TYPE,
  validateCimdDocument,
} = await import("../src/features/oauth/service/cimd.service.js");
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
});
