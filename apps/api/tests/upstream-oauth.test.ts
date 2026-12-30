import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { eq } from "drizzle-orm";
import express from "express";
import {
  McpScope,
  UpstreamAuthType,
  UpstreamOAuthStatus,
  UpstreamTransport,
  type SyncProviderResult,
  type UpstreamOAuthAuthorizeResponse,
  type UpstreamProviderDetail,
} from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.PUBLIC_URL = "http://127.0.0.1:0";
process.env.JWT_SECRET = "test-upstream-oauth-jwt-secret-12345678901234567890";
process.env.ENCRYPTION_KEY = "test-upstream-oauth-enc-key-12345678901234567890";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { auditLogs } = await import(
  "../src/features/audit/schema/audit.schema.js"
);
const { mcpProviders } = await import(
  "../src/features/providers/schema/providers.schema.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { upstreamHttpPool } = await import(
  "../src/features/providers/drivers/upstream-http.driver.js"
);
const { default: app } = await import("../src/app.js");

let mainServer: http.Server;
let baseUrl: string;
let adminToken: string;

let mockOAuthServer: http.Server;
let mockOrigin: string;

// Mock OAuth IdP & MCP state
let dcrCount = 0;
let ccTokenRequests = 0;
let authCodeTokenRequests = 0;
let refreshTokenRequests = 0;
let tokenSeq = 0;
let ccDelayMs = 0;
let ccExpiresInSec = 3600;
let authCodeExpiresInSec = 3600;
let omitNextAuthCodeRefreshToken = false;

const registeredClients = new Map<
  string,
  { secret?: string; redirectUris: string[] }
>([["m2m_client", { secret: "m2m-secret-must-not-leak-999", redirectUris: [] }]]);

const activeCodes = new Map<
  string,
  {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    resource: string;
    scope: string;
  }
>();

const activeAccessTokens = new Map<string, { label: string; scope: string }>();
const activeRefreshTokens = new Map<string, { clientId: string; scope: string }>();

async function mcpRpc(
  apiKey: string,
  method: string,
  params: Record<string, unknown> = {},
) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await res.text();
  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("text/event-stream")) {
    const dataLine = text
      .split("\n")
      .filter((l) => l.startsWith("data: "))
      .map((l) => l.slice(6))
      .join("");
    return { status: res.status, body: dataLine ? JSON.parse(dataLine) : null };
  }
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

function sha256Base64Url(input: string): string {
  return crypto
    .createHash("sha256")
    .update(input)
    .digest("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

describe("Upstream OAuth 2.1 Client Authentication (Client Credentials & Auth Code + PKCE)", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();

    // 1. Build mock OAuth 2.1 + MCP server
    const oauthApp = express();
    oauthApp.use(express.json());
    oauthApp.use(express.urlencoded({ extended: false }));

    oauthApp.get("/.well-known/oauth-protected-resource", (_req, res) => {
      res.json({
        resource: `${mockOrigin}/mcp`,
        authorization_servers: [mockOrigin],
        scopes_supported: ["mcp:read", "mcp:write"],
      });
    });

    oauthApp.get("/.well-known/oauth-protected-resource/mcp", (_req, res) => {
      res.json({
        resource: `${mockOrigin}/mcp`,
        authorization_servers: [mockOrigin],
        scopes_supported: ["mcp:read", "mcp:write"],
      });
    });

    oauthApp.get("/.well-known/oauth-authorization-server", (_req, res) => {
      res.json({
        issuer: mockOrigin,
        authorization_endpoint: `${mockOrigin}/oauth/authorize`,
        token_endpoint: `${mockOrigin}/oauth/token`,
        registration_endpoint: `${mockOrigin}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: [
          "authorization_code",
          "refresh_token",
          "client_credentials",
        ],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: [
          "none",
          "client_secret_basic",
          "client_secret_post",
        ],
        scopes_supported: ["mcp:read", "mcp:write"],
      });
    });

    oauthApp.get("/.well-known/oauth-authorization-server/bad-auth", (_req, res) => {
      res.json({
        issuer: `${mockOrigin}/bad-auth`,
        authorization_endpoint: "javascript:alert(1)",
        token_endpoint: `${mockOrigin}/oauth/token`,
      });
    });

    oauthApp.get("/.well-known/oauth-protected-resource/bad-mcp", (_req, res) => {
      res.json({
        resource: `${mockOrigin}/bad-mcp`,
        authorization_servers: [`${mockOrigin}/bad-auth`],
      });
    });

    oauthApp.post("/oauth/register", (req, res) => {
      dcrCount += 1;
      const clientId = `dcr_client_${dcrCount}`;
      const redirectUris = Array.isArray(req.body?.redirect_uris)
        ? (req.body.redirect_uris as string[])
        : [];
      registeredClients.set(clientId, { redirectUris });
      res.status(201).json({
        client_id: clientId,
        token_endpoint_auth_method: "none",
        redirect_uris: redirectUris,
      });
    });

    oauthApp.post("/oauth/token", async (req, res) => {
      const grantType = String(req.body?.grant_type ?? "");
      let clientId = String(req.body?.client_id ?? "");
      let clientSecret =
        typeof req.body?.client_secret === "string"
          ? req.body.client_secret
          : undefined;

      const authHeader = req.headers.authorization;
      if (authHeader?.startsWith("Basic ")) {
        const decoded = Buffer.from(authHeader.slice(6), "base64").toString(
          "utf8",
        );
        const sep = decoded.indexOf(":");
        if (sep !== -1) {
          clientId = decodeURIComponent(decoded.slice(0, sep));
          clientSecret = decodeURIComponent(decoded.slice(sep + 1));
        }
      }

      const client = registeredClients.get(clientId);
      if (!client) {
        res.status(401).json({
          error: "invalid_client",
          error_description: "Unknown client_id",
        });
        return;
      }
      if (client.secret && client.secret !== clientSecret) {
        res.status(401).json({
          error: "invalid_client",
          error_description: "Invalid client_secret",
        });
        return;
      }

      if (grantType === "client_credentials") {
        ccTokenRequests += 1;
        if (ccDelayMs > 0) {
          await new Promise((r) => setTimeout(r, ccDelayMs));
        }
        tokenSeq += 1;
        const accessToken = `up_cc_at_${tokenSeq}_secret`;
        const scope = String(req.body?.scope ?? "mcp:read");
        activeAccessTokens.set(accessToken, {
          label: `cc#${tokenSeq}`,
          scope,
        });
        res.json({
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: ccExpiresInSec,
          scope,
        });
        return;
      }

      if (grantType === "authorization_code") {
        authCodeTokenRequests += 1;
        const code = String(req.body?.code ?? "");
        const redirectUri = String(req.body?.redirect_uri ?? "");
        const verifier = String(req.body?.code_verifier ?? "");
        const codeEntry = activeCodes.get(code);
        activeCodes.delete(code);

        if (
          !codeEntry ||
          codeEntry.clientId !== clientId ||
          codeEntry.redirectUri !== redirectUri ||
          sha256Base64Url(verifier) !== codeEntry.codeChallenge
        ) {
          res.status(400).json({
            error: "invalid_grant",
            error_description: "Invalid authorization code or PKCE verifier",
          });
          return;
        }

        tokenSeq += 1;
        const accessToken = `up_ac_at_${tokenSeq}_secret`;
        const includeRefresh = !omitNextAuthCodeRefreshToken;
        omitNextAuthCodeRefreshToken = false;
        const refreshToken = includeRefresh
          ? `up_ac_rt_${tokenSeq}_secret`
          : undefined;
        activeAccessTokens.set(accessToken, {
          label: `ac#${tokenSeq}`,
          scope: codeEntry.scope,
        });
        if (refreshToken) {
          activeRefreshTokens.set(refreshToken, {
            clientId,
            scope: codeEntry.scope,
          });
        }

        res.json({
          access_token: accessToken,
          ...(refreshToken ? { refresh_token: refreshToken } : {}),
          token_type: "Bearer",
          expires_in: authCodeExpiresInSec,
          scope: codeEntry.scope,
        });
        return;
      }

      if (grantType === "refresh_token") {
        refreshTokenRequests += 1;
        const oldRt = String(req.body?.refresh_token ?? "");
        const rtEntry = activeRefreshTokens.get(oldRt);
        if (!rtEntry || rtEntry.clientId !== clientId) {
          res.status(400).json({
            error: "invalid_grant",
            error_description: "Refresh token expired or revoked",
          });
          return;
        }

        // Rotate refresh token
        activeRefreshTokens.delete(oldRt);
        tokenSeq += 1;
        const accessToken = `up_ac_at_${tokenSeq}_secret`;
        const newRefreshToken = `up_ac_rt_${tokenSeq}_secret`;
        activeAccessTokens.set(accessToken, {
          label: `ac#${tokenSeq}`,
          scope: rtEntry.scope,
        });
        activeRefreshTokens.set(newRefreshToken, {
          clientId,
          scope: rtEntry.scope,
        });

        res.json({
          access_token: accessToken,
          refresh_token: newRefreshToken,
          token_type: "Bearer",
          expires_in: authCodeExpiresInSec,
          scope: rtEntry.scope,
        });
        return;
      }

      res.status(400).json({ error: "unsupported_grant_type" });
    });

    oauthApp.all("/mcp", (req, res) => {
      if (req.method === "GET") {
        res.status(405).end();
        return;
      }
      if (req.method === "DELETE") {
        res.status(200).end();
        return;
      }

      const authHeader = req.headers.authorization ?? "";
      const token = authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : "";
      const tokenInfo = activeAccessTokens.get(token);
      if (!tokenInfo) {
        res
          .status(401)
          .setHeader(
            "WWW-Authenticate",
            `Bearer resource_metadata="${mockOrigin}/.well-known/oauth-protected-resource/mcp", scope="mcp:read mcp:write"`,
          )
          .json({ error: "invalid_token" });
        return;
      }

      const rpc = req.body as {
        id?: unknown;
        method?: string;
        params?: { name?: string };
      };
      if (rpc.method === "initialize") {
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: "2025-03-26",
            capabilities: { tools: {} },
            serverInfo: { name: "oauth-protected-mcp", version: "1.0.0" },
          },
        });
        return;
      }
      if (rpc.method === "notifications/initialized") {
        res.status(202).end();
        return;
      }
      if (rpc.method === "tools/list") {
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            tools: [
              {
                name: "whoami_token",
                title: "WhoAmI Token",
                description: "Returns active OAuth token label",
                inputSchema: { type: "object", properties: {} },
                annotations: { readOnlyHint: true },
              },
            ],
          },
        });
        return;
      }
      if (rpc.method === "tools/call") {
        res.json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [{ type: "text", text: `token:${tokenInfo.label}` }],
          },
        });
        return;
      }
      res.status(400).end();
    });

    mockOAuthServer = http.createServer(oauthApp);
    await new Promise<void>((resolve) =>
      mockOAuthServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const mockAddr = mockOAuthServer.address();
    if (!mockAddr || typeof mockAddr === "string") throw new Error("bind failed");
    mockOrigin = `http://127.0.0.1:${mockAddr.port}`;

    // 2. Start PrivateMCP API server
    mainServer = http.createServer(app);
    await new Promise<void>((resolve) =>
      mainServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = mainServer.address();
    if (!addr || typeof addr === "string") throw new Error("bind failed");
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const setupRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "oauthadmin",
        email: "oauthadmin@example.test",
        name: "OAuth Admin",
        password: "OAuthAdminPassword#1",
      }),
    });
    adminToken = ((await setupRes.json()) as { token: string }).token;
  });

  after(async () => {
    await upstreamHttpPool.shutdownAll();
    await new Promise<void>((resolve) => mainServer.close(() => resolve()));
    await new Promise<void>((resolve) =>
      mockOAuthServer.close(() => resolve()),
    );
  });

  it("supports oauth2_client_credentials with RFC 9728/8414 discovery, single-flight refresh lock, 401 retry, and secret redaction", async () => {
    const createRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "oauth-cc",
        name: "OAuth CC MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: `${mockOrigin}/mcp`,
        authType: UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS,
        allowPrivateNetwork: true,
        oauth: {
          clientId: "m2m_client",
          clientSecret: "m2m-secret-must-not-leak-999",
          scopes: "mcp:read",
        },
      }),
    });
    assert.equal(createRes.status, 201);
    const createdText = await createRes.text();
    assert.equal(createdText.includes("m2m-secret-must-not-leak-999"), false);
    const created = JSON.parse(createdText) as UpstreamProviderDetail;
    assert.equal(created.oauth?.hasClientSecret, true);
    assert.equal(created.oauth?.clientId, "m2m_client");

    // Audit log on create must NOT contain raw clientSecret
    const createAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, created.id))
      .all()
      .find((r) => r.action === "provider.created");
    assert.ok(createAudit);
    assert.equal(
      (createAudit.argsJson ?? "").includes("m2m-secret-must-not-leak-999"),
      false,
    );

    // Sync discovers token_endpoint via RFC 9728 + RFC 8414 and fetches M2M access token
    const sync1 = (await (
      await fetch(`${baseUrl}/api/v1/providers/${created.id}/sync`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as SyncProviderResult;
    assert.equal(sync1.ok, true);
    assert.equal(sync1.discoveredCount, 1);
    assert.equal(sync1.provider.oauth?.status, UpstreamOAuthStatus.CONNECTED);
    assert.equal(sync1.provider.oauth?.hasAccessToken, true);
    assert.equal(sync1.provider.oauth?.tokenUrl, `${mockOrigin}/oauth/token`);
    assert.equal(ccTokenRequests, 1);

    // Verify encrypted_auth_json in SQLite does NOT store plaintext tokens/secrets
    const dbRow = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, created.id))
      .get();
    assert.ok(dbRow?.encryptedAuthJson);
    assert.equal(
      dbRow.encryptedAuthJson.includes("m2m-secret-must-not-leak-999"),
      false,
    );
    assert.equal(dbRow.encryptedAuthJson.includes("up_cc_at_"), false);

    // Create MCP API key scoped to oauth-cc
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "OAuth CC Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: ["oauth-cc"],
        readonlyOnly: false,
      }),
    });
    const { secret: ccKey } = (await keyRes.json()) as { secret: string };

    // 1. Call tool using cached token (no extra token request)
    const call1 = await mcpRpc(ccKey, "tools/call", {
      name: "whoami_token",
      arguments: {},
    });
    assert.equal(call1.status, 200);
    assert.equal(
      (call1.body as { result?: { content?: Array<{ text?: string }> } }).result
        ?.content?.[0]?.text,
      "token:cc#1",
    );
    assert.equal(ccTokenRequests, 1);

    // 2. Single-flight refresh lock: mark token near-expired and fire 5 parallel calls
    const metaBefore = JSON.parse(dbRow.oauthMetaJson!) as Record<
      string,
      unknown
    >;
    db.update(mcpProviders)
      .set({
        oauthMetaJson: JSON.stringify({
          ...metaBefore,
          tokenExpiresAt: Date.now() + 5_000, // within 60s skew -> triggers refresh
        }),
      })
      .where(eq(mcpProviders.id, created.id))
      .run();

    ccDelayMs = 40;
    const beforeParallelCc = ccTokenRequests;
    const parallelResults = await Promise.all(
      Array.from({ length: 5 }, () =>
        mcpRpc(ccKey, "tools/call", {
          name: "whoami_token",
          arguments: {},
        }),
      ),
    );
    ccDelayMs = 0;

    assert.equal(ccTokenRequests - beforeParallelCc, 1);
    for (const r of parallelResults) {
      assert.equal(r.status, 200);
      assert.equal(
        (r.body as { result?: { content?: Array<{ text?: string }> } }).result
          ?.content?.[0]?.text,
        "token:cc#2",
      );
    }

    // 3. Early 401 token revocation -> 1x force-refresh + pool evict + retry succeeds
    activeAccessTokens.clear();
    const before401Cc = ccTokenRequests;
    const callAfterRevoke = await mcpRpc(ccKey, "tools/call", {
      name: "whoami_token",
      arguments: {},
    });
    assert.equal(callAfterRevoke.status, 200);
    assert.equal(ccTokenRequests - before401Cc, 1);
    assert.equal(
      (
        callAfterRevoke.body as {
          result?: { content?: Array<{ text?: string }> };
        }
      ).result?.content?.[0]?.text,
      "token:cc#3",
    );
  });

  it("supports oauth2_auth_code with RFC 9728/8414 discovery, DCR, browser callback (no Bearer), PKCE, 401 refresh rotation, expiry audit, and disconnect", async () => {
    // 1. Register provider with oauth2_auth_code and NO manual endpoints or clientId
    const createRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "oauth-ac",
        name: "OAuth AuthCode MCP",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: `${mockOrigin}/mcp`,
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(createRes.status, 201);
    const prov = (await createRes.json()) as UpstreamProviderDetail;
    assert.equal(
      prov.oauth?.status,
      UpstreamOAuthStatus.PENDING_AUTHORIZATION,
    );

    // Syncing before authorization fails clearly
    const unauthSync = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}/sync`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as SyncProviderResult;
    assert.equal(unauthSync.ok, false);
    assert.match(unauthSync.error ?? "", /requires OAuth authorization/i);

    // 2. Start authorization -> discovers endpoints + dynamically registers client (DCR)
    const authStartRes = await fetch(
      `${baseUrl}/api/v1/providers/${prov.id}/oauth/authorize`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(authStartRes.status, 200);
    const authStart = (await authStartRes.json()) as UpstreamOAuthAuthorizeResponse;
    assert.equal(authStart.dynamicClientRegistered, true);
    assert.equal(dcrCount, 1);

    const authUrl = new URL(authStart.authorizeUrl);
    assert.equal(authUrl.origin, mockOrigin);
    assert.equal(authUrl.pathname, "/oauth/authorize");
    assert.equal(authUrl.searchParams.get("response_type"), "code");
    assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
    const state = authUrl.searchParams.get("state")!;
    const clientId = authUrl.searchParams.get("client_id")!;
    const redirectUri = authUrl.searchParams.get("redirect_uri")!;
    const codeChallenge = authUrl.searchParams.get("code_challenge")!;
    const resource = authUrl.searchParams.get("resource")!;
    assert.ok(state && clientId && redirectUri && codeChallenge && resource);

    // 3. Issue mock authorization code and call browser redirect callback WITHOUT Authorization header
    const authCode = "mock_auth_code_12345";
    activeCodes.set(authCode, {
      clientId,
      redirectUri,
      codeChallenge,
      resource,
      scope: "mcp:read mcp:write",
    });

    const cbRes = await fetch(
      `${baseUrl}/api/v1/providers/oauth/callback?code=${encodeURIComponent(authCode)}&state=${encodeURIComponent(state)}`,
      { redirect: "manual" },
    );
    assert.equal(cbRes.status, 302);
    assert.equal(cbRes.headers.get("cache-control"), "no-store");
    const location = cbRes.headers.get("location") ?? "";
    assert.match(location, new RegExp(`/providers/${prov.id}\\?oauth=connected$`));
    assert.equal(location.includes("up_ac_at_"), false);
    assert.equal(location.includes("up_ac_rt_"), false);
    assert.equal(location.includes(authCode), false);
    assert.equal(authCodeTokenRequests, 1);

    // 4. Replaying the same single-use state token MUST be rejected
    const replayCb = await fetch(
      `${baseUrl}/api/v1/providers/oauth/callback?code=${encodeURIComponent(authCode)}&state=${encodeURIComponent(state)}`,
      { redirect: "manual" },
    );
    assert.equal(replayCb.status, 302);
    assert.match(
      replayCb.headers.get("location") ?? "",
      /oauth=error&oauth_error=invalid_state/,
    );

    // 5. Inspect provider detail -> connected, NO raw secrets leaked
    const detailRes = await fetch(`${baseUrl}/api/v1/providers/${prov.id}`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    const detailText = await detailRes.text();
    assert.equal(detailText.includes("up_ac_at_"), false);
    assert.equal(detailText.includes("up_ac_rt_"), false);
    const detail = JSON.parse(detailText) as UpstreamProviderDetail;
    assert.equal(detail.oauth?.status, UpstreamOAuthStatus.CONNECTED);
    assert.equal(detail.oauth?.hasAccessToken, true);
    assert.equal(detail.oauth?.hasRefreshToken, true);
    assert.equal(detail.oauth?.dynamicClientRegistered, true);

    // Verify audit log for provider.oauth.connected contains no raw tokens/code/verifier
    const connectedAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, prov.id))
      .all()
      .find((r) => r.action === "provider.oauth.connected");
    assert.ok(connectedAudit);
    assert.equal((connectedAudit.argsJson ?? "").includes("up_ac_at_"), false);
    assert.equal((connectedAudit.argsJson ?? "").includes("up_ac_rt_"), false);
    assert.equal((connectedAudit.argsJson ?? "").includes(authCode), false);

    // 6. Sync & execute tool using authorized OAuth token
    const syncOk = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}/sync`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as SyncProviderResult;
    assert.equal(syncOk.ok, true);
    assert.equal(syncOk.discoveredCount, 1);

    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "OAuth AC Key",
        scopes: [McpScope.READ],
        allowedServerIds: [],
        allowedModules: ["oauth-ac"],
        readonlyOnly: false,
      }),
    });
    const { secret: acKey } = (await keyRes.json()) as { secret: string };

    const call1 = await mcpRpc(acKey, "tools/call", {
      name: "whoami_token",
      arguments: {},
    });
    assert.equal(call1.status, 200);
    const firstLabel = (
      call1.body as { result?: { content?: Array<{ text?: string }> } }
    ).result?.content?.[0]?.text;
    assert.match(firstLabel ?? "", /^token:ac#/);

    // 7. Revoke access token early (keep refresh token) -> 401 triggers 1x force-refresh + pool evict + retry
    activeAccessTokens.clear();
    const beforeRefresh = refreshTokenRequests;
    const call2 = await mcpRpc(acKey, "tools/call", {
      name: "whoami_token",
      arguments: {},
    });
    assert.equal(call2.status, 200);
    assert.equal(refreshTokenRequests - beforeRefresh, 1);
    const secondLabel = (
      call2.body as { result?: { content?: Array<{ text?: string }> } }
    ).result?.content?.[0]?.text;
    assert.match(secondLabel ?? "", /^token:ac#/);
    assert.notEqual(secondLabel, firstLabel);

    // 8. Re-authorizing with a grant that omits refresh_token MUST replace (clear) prior refresh_token
    const reAuthNoRtStart = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}/oauth/authorize`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as UpstreamOAuthAuthorizeResponse;
    const reAuthNoRtUrl = new URL(reAuthNoRtStart.authorizeUrl);
    const reAuthCode = "mock_auth_code_no_rt";
    activeCodes.set(reAuthCode, {
      clientId: reAuthNoRtUrl.searchParams.get("client_id")!,
      redirectUri: reAuthNoRtUrl.searchParams.get("redirect_uri")!,
      codeChallenge: reAuthNoRtUrl.searchParams.get("code_challenge")!,
      resource: reAuthNoRtUrl.searchParams.get("resource")!,
      scope: "mcp:read",
    });
    omitNextAuthCodeRefreshToken = true;
    const reAuthNoRtCb = await fetch(
      `${baseUrl}/api/v1/providers/oauth/callback?code=${encodeURIComponent(reAuthCode)}&state=${encodeURIComponent(reAuthNoRtUrl.searchParams.get("state")!)}`,
      { redirect: "manual" },
    );
    assert.equal(reAuthNoRtCb.status, 302);
    assert.match(
      reAuthNoRtCb.headers.get("location") ?? "",
      new RegExp(`/providers/${prov.id}\\?oauth=connected$`),
    );
    const noRtDetail = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as UpstreamProviderDetail;
    assert.equal(noRtDetail.oauth?.status, UpstreamOAuthStatus.CONNECTED);
    assert.equal(noRtDetail.oauth?.hasAccessToken, true);
    assert.equal(noRtDetail.oauth?.hasRefreshToken, false);

    // Reconnect once more WITH refresh token so we can test invalid_grant expiry path
    const reAuthWithRtStart = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}/oauth/authorize`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as UpstreamOAuthAuthorizeResponse;
    const reAuthWithRtUrl = new URL(reAuthWithRtStart.authorizeUrl);
    const reAuthCode2 = "mock_auth_code_with_rt";
    activeCodes.set(reAuthCode2, {
      clientId: reAuthWithRtUrl.searchParams.get("client_id")!,
      redirectUri: reAuthWithRtUrl.searchParams.get("redirect_uri")!,
      codeChallenge: reAuthWithRtUrl.searchParams.get("code_challenge")!,
      resource: reAuthWithRtUrl.searchParams.get("resource")!,
      scope: "mcp:read mcp:write",
    });
    const reAuthWithRtCb = await fetch(
      `${baseUrl}/api/v1/providers/oauth/callback?code=${encodeURIComponent(reAuthCode2)}&state=${encodeURIComponent(reAuthWithRtUrl.searchParams.get("state")!)}`,
      { redirect: "manual" },
    );
    assert.equal(reAuthWithRtCb.status, 302);

    // 9. Revoke BOTH access token and refresh token -> invalid_grant marks EXPIRED & logs provider.oauth.expired
    activeAccessTokens.clear();
    activeRefreshTokens.clear();
    const callExpired = await mcpRpc(acKey, "tools/call", {
      name: "whoami_token",
      arguments: {},
    });
    assert.equal(callExpired.status, 200);
    assert.equal(
      (callExpired.body as { result?: { isError?: boolean } }).result?.isError,
      true,
    );

    const expiredDetail = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as UpstreamProviderDetail;
    assert.equal(expiredDetail.oauth?.status, UpstreamOAuthStatus.EXPIRED);

    const expiredAudit = db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.targetId, prov.id))
      .all()
      .find((r) => r.action === "provider.oauth.expired");
    assert.ok(expiredAudit);

    // 10. Changing upstream URL (even while Edit modal echoes old discovered endpoints & DCR clientId)
    // clears tokens, stale discovered endpoints, DCR client, and pending states so Authorize re-discovers + re-registers
    const reAuthStart = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}/oauth/authorize`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as UpstreamOAuthAuthorizeResponse;
    const staleState = new URL(reAuthStart.authorizeUrl).searchParams.get("state")!;
    const beforePatchDetail = (await (
      await fetch(`${baseUrl}/api/v1/providers/${prov.id}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as UpstreamProviderDetail;

    const patchUrlRes = await fetch(`${baseUrl}/api/v1/providers/${prov.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        url: `${mockOrigin}/mcp?v=2`,
        oauth: {
          issuerUrl: beforePatchDetail.oauth?.issuerUrl,
          authorizationUrl: beforePatchDetail.oauth?.authorizationUrl,
          tokenUrl: beforePatchDetail.oauth?.tokenUrl,
          registrationUrl: beforePatchDetail.oauth?.registrationUrl,
          clientId: beforePatchDetail.oauth?.clientId,
        },
      }),
    });
    assert.equal(patchUrlRes.status, 200);
    const afterUrlPatch = (await patchUrlRes.json()) as UpstreamProviderDetail;
    assert.equal(afterUrlPatch.oauth?.hasAccessToken, false);
    assert.equal(afterUrlPatch.oauth?.hasRefreshToken, false);
    assert.equal(afterUrlPatch.oauth?.issuerUrl, null);
    assert.equal(afterUrlPatch.oauth?.authorizationUrl, null);
    assert.equal(afterUrlPatch.oauth?.tokenUrl, null);
    assert.equal(afterUrlPatch.oauth?.registrationUrl, null);
    assert.equal(afterUrlPatch.oauth?.clientId, null);
    assert.equal(afterUrlPatch.oauth?.dynamicClientRegistered, false);
    assert.equal(
      afterUrlPatch.oauth?.status,
      UpstreamOAuthStatus.PENDING_AUTHORIZATION,
    );
    // Stale state started before URL change must be invalidated
    const staleCb = await fetch(
      `${baseUrl}/api/v1/providers/oauth/callback?code=any&state=${encodeURIComponent(staleState)}`,
      { redirect: "manual" },
    );
    assert.equal(staleCb.status, 302);
    assert.match(
      staleCb.headers.get("location") ?? "",
      /oauth=error&oauth_error=invalid_state/,
    );
    // Next Authorize re-runs discovery + DCR cleanly
    const dcrBeforeReDiscover = dcrCount;
    const freshAuthRes = await fetch(
      `${baseUrl}/api/v1/providers/${prov.id}/oauth/authorize`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(freshAuthRes.status, 200);
    assert.equal(dcrCount, dcrBeforeReDiscover + 1);

    // 11. Disconnect clears OAuth tokens and resets status
    const discRes = await fetch(
      `${baseUrl}/api/v1/providers/${prov.id}/oauth/disconnect`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(discRes.status, 200);
    const disconnected = (await discRes.json()) as UpstreamProviderDetail;
    assert.equal(
      disconnected.oauth?.status,
      UpstreamOAuthStatus.PENDING_AUTHORIZATION,
    );
    assert.equal(disconnected.oauth?.hasAccessToken, false);
    assert.equal(disconnected.oauth?.hasRefreshToken, false);
  });

  it("enforces SSRF and scheme protection on manual and discovered OAuth URLs", async () => {
    const ssrfCases = [
      {
        slug: "ssrf-oauth-token",
        oauth: {
          clientId: "c1",
          tokenUrl: "http://127.0.0.1:9999/oauth/token",
        },
        authType: UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS,
      },
      {
        slug: "ssrf-oauth-auth-http",
        oauth: {
          authorizationUrl: "http://127.0.0.1:9999/oauth/authorize",
          tokenUrl: "https://1.1.1.1/oauth/token",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
      {
        slug: "ssrf-oauth-public-http-auth",
        oauth: {
          authorizationUrl: "http://1.1.1.1/oauth/authorize",
          tokenUrl: "https://1.1.1.1/oauth/token",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
      {
        slug: "ssrf-oauth-public-http-token",
        oauth: {
          clientId: "c1",
          tokenUrl: "http://1.1.1.1/oauth/token",
        },
        authType: UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS,
      },
      {
        slug: "ssrf-oauth-public-http-issuer",
        oauth: {
          issuerUrl: "http://1.1.1.1",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
      {
        slug: "ssrf-oauth-public-http-reg",
        oauth: {
          registrationUrl: "http://1.1.1.1/oauth/register",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
      {
        slug: "ssrf-oauth-auth-js",
        oauth: {
          authorizationUrl: "javascript:alert(1)",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
      {
        slug: "ssrf-oauth-issuer-meta",
        oauth: {
          issuerUrl: "https://169.254.169.254/latest/meta-data",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
      {
        slug: "ssrf-oauth-reg-private",
        oauth: {
          registrationUrl: "https://10.0.0.1/oauth/register",
        },
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
      },
    ];

    for (const tc of ssrfCases) {
      const res = await fetch(`${baseUrl}/api/v1/providers`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          slug: tc.slug,
          name: `SSRF ${tc.slug}`,
          transport: UpstreamTransport.STREAMABLE_HTTP,
          url: "https://1.1.1.1/mcp",
          authType: tc.authType,
          allowPrivateNetwork: false,
          oauth: tc.oauth,
        }),
      });
      assert.equal(
        res.status,
        400,
        `Expected 400 SSRF block for ${tc.slug}, got ${res.status}`,
      );
    }

    // Discovered authorization_endpoint with non-http(s) scheme (javascript:) must be rejected
    const badProvRes = await fetch(`${baseUrl}/api/v1/providers`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "bad-discovered-auth",
        name: "Bad Discovered Auth",
        transport: UpstreamTransport.STREAMABLE_HTTP,
        url: `${mockOrigin}/bad-mcp`,
        authType: UpstreamAuthType.OAUTH2_AUTH_CODE,
        allowPrivateNetwork: true,
      }),
    });
    assert.equal(badProvRes.status, 201);
    const badProv = (await badProvRes.json()) as UpstreamProviderDetail;
    const badAuthStart = await fetch(
      `${baseUrl}/api/v1/providers/${badProv.id}/oauth/authorize`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(badAuthStart.status, 400);
  });
});
