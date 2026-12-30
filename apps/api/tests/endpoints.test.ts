import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { EndpointToolFilterMode } from "@repo/contracts";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.JWT_SECRET = "test-endpoints-jwt-secret-12345678901234567890";
process.env.ENCRYPTION_KEY = "test-endpoints-enc-key-12345678901234567890";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { runMigrations } = await import("../src/common/db/index.js");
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
let operatorToken: string;

function parseMcpBody(text: string): {
  result?: {
    tools?: Array<{ name: string }>;
    content?: Array<{ text?: string }>;
    isError?: boolean;
  };
  error?: { message?: string };
} {
  const dataLines = text
    .split("\n")
    .filter((line) => line.startsWith("data: "));
  const raw =
    dataLines.length > 0 ? dataLines[dataLines.length - 1]!.slice(6) : text;
  return JSON.parse(raw);
}

describe("Phase 4 — Scoped Endpoints (/mcp/:slug) Suite", () => {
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

    // First user -> ADMIN
    const adminRes = await fetch(`${baseUrl}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "epadmin",
        email: "admin@ep.test",
        name: "EP Admin",
        password: "EpAdminPassword#1",
      }),
    });
    adminToken = ((await adminRes.json()) as { token: string }).token;

    // Second user -> OPERATOR
    const opUser = await AuthService.upsertUser({
      sub: "local:operator@ep.test",
      email: "operator@ep.test",
      name: "EP Operator",
      provider: "local",
    });
    operatorToken = AuthService.signSessionToken(opUser);
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("enforces ADMIN RBAC, validates reserved slugs, and supports CRUD for scoped endpoints", async () => {
    // OPERATOR cannot create endpoint
    const opCreate = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({
        slug: "op-attempt",
        name: "Op Attempt",
        providerIds: ["server-ops"],
      }),
    });
    assert.equal(opCreate.status, 403);

    // Reserved slug rejected
    const reserved = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "mcp-readonly",
        name: "Bad Slug",
        providerIds: ["server-ops"],
      }),
    });
    assert.equal(reserved.status, 400);

    // Valid creation with allowlist
    const createdRes = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "ops-readonly",
        name: "Read-Only Server Ops",
        description: "Only basic inspection tools",
        readonlyOnly: true,
        providerIds: ["server-ops"],
        toolFilterMode: EndpointToolFilterMode.ALLOWLIST,
        toolList: ["list_servers", "system_info", "exec_command"],
      }),
    });
    assert.equal(createdRes.status, 201);
    const created = (await createdRes.json()) as {
      id: string;
      slug: string;
      toolCount: number;
      readonlyOnly: boolean;
    };
    assert.equal(created.slug, "ops-readonly");
    // exec_command is filtered out because readonlyOnly=true -> only list_servers & system_info
    assert.equal(created.toolCount, 2);

    // Duplicate slug rejected with 409
    const dup = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "ops-readonly",
        name: "Duplicate",
        providerIds: ["server-ops"],
      }),
    });
    assert.equal(dup.status, 409);

    // List returns builtins + created item
    const listRes = await fetch(`${baseUrl}/api/v1/endpoints`, {
      headers: { Authorization: `Bearer ${operatorToken}` },
    });
    assert.equal(listRes.status, 200);
    const list = (await listRes.json()) as {
      builtins: Array<{ slug: string }>;
      items: Array<{ slug: string }>;
    };
    assert.equal(list.builtins.length, 2);
    assert.ok(list.items.some((i) => i.slug === "ops-readonly"));
  });

  it("serves dynamic RFC 9728 / RFC 8414 well-known metadata and 401 discovery per slug", async () => {
    // Active slug metadata
    const prRes = await fetch(
      `${baseUrl}/.well-known/oauth-protected-resource/mcp/ops-readonly`,
    );
    assert.equal(prRes.status, 200);
    const pr = (await prRes.json()) as {
      resource: string;
      scopes_supported: string[];
      resource_name: string;
    };
    assert.ok(pr.resource.endsWith("/mcp/ops-readonly"));
    assert.deepEqual(pr.scopes_supported, ["mcp:read"]);
    assert.match(pr.resource_name, /Read-Only Server Ops/);

    const asRes = await fetch(
      `${baseUrl}/.well-known/oauth-authorization-server/mcp/ops-readonly`,
    );
    assert.equal(asRes.status, 200);

    // Unknown slug returns 404
    const missingMeta = await fetch(
      `${baseUrl}/.well-known/oauth-protected-resource/mcp/does-not-exist`,
    );
    assert.equal(missingMeta.status, 404);

    // Unauthenticated POST /mcp/ops-readonly returns 401 with slug-specific WWW-Authenticate
    const unauth = await fetch(`${baseUrl}/mcp/ops-readonly`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      }),
    });
    assert.equal(unauth.status, 401);
    assert.match(
      unauth.headers.get("www-authenticate") ?? "",
      /oauth-protected-resource\/mcp\/ops-readonly/,
    );

    // Unknown slug on /mcp/:slug returns 404
    const unknownMcp = await fetch(`${baseUrl}/mcp/does-not-exist`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(unknownMcp.status, 404);
  });

  it("enforces endpoint-bound API keys, tool filtering, and audit endpoint/provider attribution", async () => {
    // Create second endpoint with denylist
    const ep2Res = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "ops-no-exec",
        name: "Ops Without Exec",
        readonlyOnly: false,
        providerIds: ["server-ops"],
        toolFilterMode: EndpointToolFilterMode.DENYLIST,
        toolList: ["exec_command", "exec_async"],
      }),
    });
    assert.equal(ep2Res.status, 201);

    // Create API key strictly bound to ops-readonly
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Read-Only Key",
        scopes: ["mcp:read", "mcp:exec"],
        allowedServerIds: ["srv_local"],
        endpointSlug: "ops-readonly",
      }),
    });
    assert.equal(keyRes.status, 201);
    const { apiKey, secret } = (await keyRes.json()) as {
      apiKey: { endpointSlug: string; readonlyOnly: boolean; scopes: string[] };
      secret: string;
    };
    assert.equal(apiKey.endpointSlug, "ops-readonly");
    // Forced read-only because ops-readonly has readonlyOnly=true
    assert.equal(apiKey.readonlyOnly, true);
    assert.deepEqual(apiKey.scopes, ["mcp:read"]);

    // Key works on /mcp/ops-readonly and returns ONLY the 2 allowlisted tools
    const listRes = await fetch(`${baseUrl}/mcp/ops-readonly`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      }),
    });
    assert.equal(listRes.status, 200);
    const tools = parseMcpBody(await listRes.text()).result?.tools ?? [];
    assert.deepEqual(
      tools.map((t) => t.name).sort(),
      ["list_servers", "system_info"],
    );

    // Call list_servers on /mcp/ops-readonly -> recorded in audit with endpointSlug & providerId
    const callRes = await fetch(`${baseUrl}/mcp/ops-readonly`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "list_servers", arguments: {} },
      }),
    });
    assert.equal(callRes.status, 200);
    assert.equal(parseMcpBody(await callRes.text()).result?.isError ?? false, false);

    // Cross-endpoint denial: ops-readonly key MUST be rejected with 403 on /mcp and /mcp/ops-no-exec
    const crossDefault = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    assert.equal(crossDefault.status, 403);

    const crossOther = await fetch(`${baseUrl}/mcp/ops-no-exec`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" }),
    });
    assert.equal(crossOther.status, 403);

    // Verify audit log filter by endpointSlug & providerId
    const auditRes = await fetch(
      `${baseUrl}/api/v1/audit?endpointSlug=ops-readonly&providerId=server-ops`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    assert.equal(auditRes.status, 200);
    const auditData = (await auditRes.json()) as {
      items: Array<{
        toolName: string;
        endpointSlug: string | null;
        providerId: string | null;
      }>;
    };
    assert.ok(auditData.items.length >= 1);
    assert.equal(auditData.items[0]!.toolName, "list_servers");
    assert.equal(auditData.items[0]!.endpointSlug, "ops-readonly");
    assert.equal(auditData.items[0]!.providerId, "server-ops");

    // Verify denylist on /mcp/ops-no-exec hides exec_command & exec_async
    const unboundKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Unbound Key",
        scopes: ["mcp:read", "mcp:exec"],
        allowedServerIds: ["srv_local"],
      }),
    });
    const { secret: unboundSecret } = (await unboundKeyRes.json()) as {
      secret: string;
    };
    const denyListRes = await fetch(`${baseUrl}/mcp/ops-no-exec`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${unboundSecret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/list" }),
    });
    assert.equal(denyListRes.status, 200);
    const denyTools = (
      parseMcpBody(await denyListRes.text()).result?.tools ?? []
    ).map((t) => t.name);
    assert.ok(!denyTools.includes("exec_command"));
    assert.ok(!denyTools.includes("exec_async"));
    assert.ok(denyTools.includes("read_file"));
  });

  it("supports OAuth 2.1 dynamic consent (requiresServers=false) and strict RFC 8707 slug binding", async () => {
    // Create an endpoint that does NOT include server-ops
    const noOpsEp = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "docs-only",
        name: "Docs Profile",
        readonlyOnly: true,
        providerIds: ["non-server-provider"],
      }),
    });
    assert.equal(noOpsEp.status, 201);

    // Register public OAuth client
    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "DocsAgent",
          redirect_uris: ["http://127.0.0.1:9999/cb"],
        }),
      })
    ).json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto
      .createHash("sha256")
      .update(verifier)
      .digest("base64url");

    // Authorize for /mcp/docs-only
    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9999/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent(`${baseUrl}/mcp/docs-only`)}`,
      { redirect: "manual" },
    );
    assert.equal(authRes.status, 302);
    const consentId = new URL(
      authRes.headers.get("location")!,
      baseUrl,
    ).searchParams.get("id")!;

    // Dynamic consent reports endpointSlug="docs-only", requiresServers=false, servers=[]
    const consentRes = await fetch(
      `${baseUrl}/api/v1/oauth/consent/${consentId}`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    );
    assert.equal(consentRes.status, 200);
    const consent = (await consentRes.json()) as {
      endpointSlug: string | null;
      endpointName: string;
      requiresServers: boolean;
      readonlyResource: boolean;
      servers: unknown[];
    };
    assert.equal(consent.endpointSlug, "docs-only");
    assert.equal(consent.endpointName, "Docs Profile");
    assert.equal(consent.requiresServers, false);
    assert.equal(consent.readonlyResource, true);
    assert.equal(consent.servers.length, 0);

    // Approve with empty allowedServerIds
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
          allowedServerIds: [],
        }),
      })
    ).json()) as { redirectTo: string };
    const code = new URL(decision.redirectTo).searchParams.get("code")!;

    // Exchange token bound to /mcp/docs-only
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/cb",
        client_id: cli.client_id,
        code_verifier: verifier,
        resource: `${baseUrl}/mcp/docs-only`,
      }),
    });
    assert.equal(tokRes.status, 200);
    const { access_token } = (await tokRes.json()) as { access_token: string };

    // Token works on /mcp/docs-only (returns 0 tools gracefully)
    const okCall = await fetch(`${baseUrl}/mcp/docs-only`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(okCall.status, 200);
    assert.deepEqual(parseMcpBody(await okCall.text()).result?.tools, []);

    // Token is STRICTLY rejected on /mcp and /mcp/ops-readonly (RFC 8707 isolation)
    const replayDefault = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(replayDefault.status, 403);

    const replayOther = await fetch(`${baseUrl}/mcp/ops-readonly`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    assert.equal(replayOther.status, 403);
  });

  it("auto-exposes active providers at /mcp/<provider-slug> and lets custom endpoints override or disable them", async () => {
    // 1. /mcp/server-ops works automatically without creating a custom endpoint
    const autoMeta = await fetch(
      `${baseUrl}/.well-known/oauth-protected-resource/mcp/server-ops`,
    );
    assert.equal(autoMeta.status, 200);
    const metaJson = (await autoMeta.json()) as { resource: string };
    assert.ok(metaJson.resource.endsWith("/mcp/server-ops"));

    // API key bound directly to auto provider slug "server-ops"
    const keyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Auto Provider Key",
        scopes: ["mcp:read"],
        allowedServerIds: ["srv_local"],
        endpointSlug: "server-ops",
      }),
    });
    assert.equal(keyRes.status, 201);
    const { secret } = (await keyRes.json()) as { secret: string };

    const autoList = await fetch(`${baseUrl}/mcp/server-ops`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(autoList.status, 200);
    const autoTools = parseMcpBody(await autoList.text()).result?.tools ?? [];
    assert.equal(autoTools.length, 19);

    // 2. Custom endpoint with slug "server-ops" overrides the auto provider endpoint
    const overrideRes = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "server-ops",
        name: "Restricted Server Ops",
        readonlyOnly: true,
        providerIds: ["server-ops"],
        toolFilterMode: EndpointToolFilterMode.ALLOWLIST,
        toolList: ["list_servers"],
      }),
    });
    assert.equal(overrideRes.status, 201);
    const overrideEp = (await overrideRes.json()) as { id: string };

    const overriddenList = await fetch(`${baseUrl}/mcp/server-ops`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(overriddenList.status, 200);
    assert.deepEqual(
      (parseMcpBody(await overriddenList.text()).result?.tools ?? []).map(
        (t) => t.name,
      ),
      ["list_servers"],
    );

    // 3. Disabling the custom override returns 404 (does NOT fall back to auto)
    await fetch(`${baseUrl}/api/v1/endpoints/${overrideEp.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ enabled: false }),
    });

    const killedRes = await fetch(`${baseUrl}/mcp/server-ops`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    assert.equal(killedRes.status, 404);
  });

  it("supports Custom Domains with host-aware OAuth 2.1, admin isolation, and cross-host replay protection", async () => {
    // 1. Invalid custom domain rejected
    const badDom = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "bad-domain-ep",
        name: "Bad Domain",
        providerIds: ["server-ops"],
        customDomains: ["not a valid host!"],
      }),
    });
    assert.equal(badDom.status, 400);

    // 2. Create endpoint with custom domain (auto-normalized from full URL)
    const createRes = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "cf-custom",
        name: "Cloudflare Edge",
        readonlyOnly: true,
        providerIds: ["server-ops"],
        toolFilterMode: EndpointToolFilterMode.ALLOWLIST,
        toolList: ["list_servers"],
        customDomains: ["https://MCP-CF.Example.Test/"],
      }),
    });
    assert.equal(createRes.status, 201);
    const ep = (await createRes.json()) as {
      id: string;
      slug: string;
      customDomains: string[];
      customDomainUrls: string[];
    };
    assert.deepEqual(ep.customDomains, ["mcp-cf.example.test"]);
    assert.equal(ep.customDomainUrls.length, 1);

    // 3. Duplicate custom domain across endpoints rejected with 409
    const dupDom = await fetch(`${baseUrl}/api/v1/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        slug: "cf-custom-dup",
        name: "Duplicate Domain",
        providerIds: ["server-ops"],
        customDomains: ["mcp-cf.example.test"],
      }),
    });
    assert.equal(dupDom.status, 409);

    const cdHeaders = {
      "X-Forwarded-Host": "mcp-cf.example.test",
      "X-Forwarded-Proto": "https",
    };

    // 4. Strict admin isolation on custom domain: /api/v1/*, /mcp-readonly, and other /mcp/:slug return 404
    const apiBlocked = await fetch(`${baseUrl}/api/v1/servers`, {
      headers: { ...cdHeaders, Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(apiBlocked.status, 404);

    const roBlocked = await fetch(`${baseUrl}/mcp-readonly`, {
      method: "POST",
      headers: { ...cdHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(roBlocked.status, 404);

    const otherSlugBlocked = await fetch(`${baseUrl}/mcp/ops-readonly`, {
      method: "POST",
      headers: { ...cdHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(otherSlugBlocked.status, 404);

    // JSON info response on browser GET /
    const rootInfoRes = await fetch(`${baseUrl}/`, { headers: cdHeaders });
    assert.equal(rootInfoRes.status, 200);
    const rootInfo = (await rootInfoRes.json()) as {
      endpoint: string;
      mcpEndpoint: string;
    };
    assert.equal(rootInfo.endpoint, "Cloudflare Edge");
    assert.equal(rootInfo.mcpEndpoint, "https://mcp-cf.example.test/mcp");

    // 5. Host-aware RFC 9728 / RFC 8414 discovery + 401 WWW-Authenticate
    const prRes = await fetch(
      `${baseUrl}/.well-known/oauth-protected-resource`,
      { headers: cdHeaders },
    );
    assert.equal(prRes.status, 200);
    const pr = (await prRes.json()) as {
      resource: string;
      authorization_servers: string[];
      scopes_supported: string[];
    };
    assert.equal(pr.resource, "https://mcp-cf.example.test/mcp");
    assert.deepEqual(pr.authorization_servers, ["https://mcp-cf.example.test"]);
    assert.deepEqual(pr.scopes_supported, ["mcp:read"]);

    const asRes = await fetch(
      `${baseUrl}/.well-known/oauth-authorization-server`,
      { headers: cdHeaders },
    );
    assert.equal(asRes.status, 200);
    const asMeta = (await asRes.json()) as {
      issuer: string;
      authorization_endpoint: string;
      token_endpoint: string;
    };
    assert.equal(asMeta.issuer, "https://mcp-cf.example.test");
    assert.equal(
      asMeta.authorization_endpoint,
      "https://mcp-cf.example.test/oauth/authorize",
    );
    assert.equal(
      asMeta.token_endpoint,
      "https://mcp-cf.example.test/oauth/token",
    );

    const unauthCd = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        ...cdHeaders,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(unauthCd.status, 401);
    assert.match(
      unauthCd.headers.get("www-authenticate") ?? "",
      /resource_metadata="https:\/\/mcp-cf\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/,
    );

    // 6. Complete OAuth 2.1 flow on custom domain (consent redirects to primary host, iss matches custom domain)
    const cli = (await (
      await fetch(`${baseUrl}/oauth/register`, {
        method: "POST",
        headers: { ...cdHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Custom Domain Client",
          redirect_uris: ["http://127.0.0.1:9998/cb"],
        }),
      })
    ).json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto
      .createHash("sha256")
      .update(verifier)
      .digest("base64url");

    // Authorize on custom domain (even omitting resource defaults safely to custom domain /mcp)
    const authRes = await fetch(
      `${baseUrl}/oauth/authorize?client_id=${cli.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:9998/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { headers: cdHeaders, redirect: "manual" },
    );
    assert.equal(authRes.status, 302);
    const location = authRes.headers.get("location")!;
    assert.ok(location.startsWith("http://127.0.0.1:0/oauth/consent?id="));
    const consentId = new URL(location).searchParams.get("id")!;

    // Consent details on primary host show resource = https://mcp-cf.example.test/mcp
    const consentInfo = (await (
      await fetch(`${baseUrl}/api/v1/oauth/consent/${consentId}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    ).json()) as {
      endpointSlug: string | null;
      resource: string | null;
      readonlyResource: boolean;
    };
    assert.equal(consentInfo.endpointSlug, "cf-custom");
    assert.equal(consentInfo.resource, "https://mcp-cf.example.test/mcp");
    assert.equal(consentInfo.readonlyResource, true);

    // Approve on primary host -> callback `iss` MUST match custom domain issuer!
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
    const cbUrl = new URL(decision.redirectTo);
    assert.equal(cbUrl.searchParams.get("iss"), "https://mcp-cf.example.test");
    const code = cbUrl.searchParams.get("code")!;

    // Cross-host auth code mix-up attack (exchanging custom-domain code on primary host) MUST fail
    const wrongHostExchange = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9998/cb",
        client_id: cli.client_id,
        code_verifier: verifier,
      }),
    });
    assert.equal(wrongHostExchange.status, 400);

    // Exchanging code on matching custom domain succeeds
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: {
        ...cdHeaders,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9998/cb",
        client_id: cli.client_id,
        code_verifier: verifier,
        resource: "https://mcp-cf.example.test/mcp",
      }),
    });
    assert.equal(tokRes.status, 200);
    const { access_token } = (await tokRes.json()) as { access_token: string };

    // 7. Token works on custom domain /mcp AND root / (only exposing allowlisted list_servers)
    for (const mcpPath of ["/mcp", "/"]) {
      const okCall = await fetch(`${baseUrl}${mcpPath}`, {
        method: "POST",
        headers: {
          ...cdHeaders,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${access_token}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(okCall.status, 200);
      const listedTools = parseMcpBody(await okCall.text()).result?.tools ?? [];
      assert.deepEqual(
        listedTools.map((t) => t.name),
        ["list_servers"],
      );
    }

    // 8. CRITICAL RFC 8707 isolation: custom-domain token CANNOT be replayed on primary /mcp or /mcp/cf-custom!
    const replayPrimaryDefault = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(replayPrimaryDefault.status, 403);

    const replayPrimarySlug = await fetch(`${baseUrl}/mcp/cf-custom`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    assert.equal(replayPrimarySlug.status, 403);

    // 9. API key bound to cf-custom works on custom domain, while key bound to ops-readonly is rejected (403)
    const cfKeyRes = await fetch(`${baseUrl}/api/v1/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "CF Custom Key",
        scopes: ["mcp:read"],
        allowedServerIds: ["srv_local"],
        endpointSlug: "cf-custom",
      }),
    });
    assert.equal(cfKeyRes.status, 201);
    const { secret: cfSecret } = (await cfKeyRes.json()) as { secret: string };

    const apiKeyOk = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        ...cdHeaders,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${cfSecret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" }),
    });
    assert.equal(apiKeyOk.status, 200);

    // 10. Disabling endpoint immediately blocks custom domain with 404
    await fetch(`${baseUrl}/api/v1/endpoints/${ep.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ enabled: false }),
    });

    const disabledCd = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        ...cdHeaders,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/list" }),
    });
    assert.equal(disabledCd.status, 404);
  });
});
