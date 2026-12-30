import { and, count, desc, eq, inArray, isNull, lt } from "drizzle-orm";
import {
  AuditAuthType,
  AuditStatus,
  MCP_SCOPES,
  McpAuthType,
  McpScope,
  OAuthClientRecord,
  OAuthConsentDetails,
  OAuthTokenRecord,
  SseEventType,
  UserProfile,
  UserRole,
} from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import {
  oauthAuthCodes,
  oauthClients,
  oauthConsentRequests,
  oauthTokens,
} from "../schema/oauth.schema.js";
import { users } from "../../auth/schema/auth.schema.js";
import { servers } from "../../servers/schema/servers.schema.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { EndpointsService } from "../../endpoints/service/endpoints.service.js";
import type { CustomDomainContext } from "../../../common/middleware/custom-domain.middleware.js";
import { CONFIG } from "../../../common/config/index.js";
import {
  constantTimeEqual,
  randomId,
  randomToken,
  sha256Base64Url,
  sha256Hex,
} from "../../../common/crypto/index.js";
import {
  AppError,
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
} from "../../../common/errors/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import {
  isValidOAuthRedirectUri,
  type ConsentDecisionInput,
  type RegisterClientInput,
  type TokenRequestInput,
} from "../dto/oauth.dto.js";
import {
  ALLOWED_CLIENT_ASSERTION_ALGS,
  extractClientIdFromAssertion,
  fetchCimdDocument,
  isCimdClientId,
  verifyPrivateKeyJwtAssertion,
} from "./cimd.service.js";

export interface VerifiedMcpToken {
  authType: McpAuthType;
  auditAuthType?: AuditAuthType;
  tokenId: string;
  clientId: string;
  clientName: string;
  userId: string;
  userName: string;
  userEmail: string | null;
  scopes: McpScope[];
  allowedServerIds: string[];
  allowedModules: string[];
  resource: string | null;
  expiresAt: number;
}

function parseScopes(scopeStr: string | undefined): McpScope[] {
  if (!scopeStr) return [McpScope.READ];
  const valid = new Set<string>(MCP_SCOPES);
  const parsed = scopeStr
    .split(/\s+/)
    .map((s) => s.trim())
    .filter((s): s is McpScope => valid.has(s));
  return parsed.length > 0 ? Array.from(new Set(parsed)) : [McpScope.READ];
}

function normalizeResourceUrl(resource: string): string {
  return resource.trim().replace(/\/+$/, "");
}

function isReadonlyResource(resource: string | null | undefined): boolean {
  if (!resource) return false;
  const resolved = EndpointsService.resolveResourceTarget(resource);
  if (resolved) return resolved.readonlyOnly;
  return normalizeResourceUrl(resource).endsWith("/mcp-readonly");
}

function validateAllowedResource(
  resource: string | undefined,
  customDomain?: CustomDomainContext,
): string | null {
  if (customDomain) {
    const canonical = `${customDomain.origin}/mcp`;
    if (!resource) return canonical;
    const normalized = normalizeResourceUrl(resource);
    const resolved = EndpointsService.resolveResourceTarget(normalized);
    if (!resolved || resolved.customDomain !== customDomain.hostname) {
      throw new AppError(
        `Invalid resource indicator '${resource}' for custom domain '${customDomain.hostname}'`,
        400,
        "INVALID_TARGET",
      );
    }
    return normalized;
  }

  if (!resource) return null;
  const normalized = normalizeResourceUrl(resource);
  const resolved = EndpointsService.resolveResourceTarget(normalized);
  if (resolved && resolved.customDomain === null) {
    return normalized;
  }
  throw new AppError(
    `Invalid resource indicator '${resource}'`,
    400,
    "INVALID_TARGET",
  );
}

const KNOWN_REDIRECT_HOSTS: Array<{ match: string; name: string }> = [
  { match: "oauth-redirect.googleusercontent.com", name: "Gemini (Google)" },
  { match: "chatgpt.com", name: "ChatGPT" },
  { match: "claude.ai", name: "Claude" },
  { match: "grok.com", name: "Grok" },
  { match: "muse.ai", name: "Muse.ai" },
];

const PRIVATEMCP_DCR_ID_RE = /^mcp_cli_[0-9a-f]{24}$/;

function inferClientNameFromRedirect(redirectUri: string): string {
  try {
    const host = new URL(redirectUri).hostname.toLowerCase();
    const matched = KNOWN_REDIRECT_HOSTS.find(
      (k) => host === k.match || host.endsWith(`.${k.match}`),
    );
    return matched ? matched.name : host;
  } catch {
    return "MCP Client";
  }
}

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

async function verifyClientAuthentication(
  client: typeof oauthClients.$inferSelect,
  input: {
    client_id?: string;
    client_secret?: string;
    client_assertion_type?: string;
    client_assertion?: string;
  },
  issuerOrigin?: string,
): Promise<void> {
  if (input.client_id && input.client_id !== client.clientId) {
    throw new AppError("client_id mismatch", 400, "INVALID_CLIENT");
  }

  if (client.tokenEndpointAuthMethod === "private_key_jwt") {
    await verifyPrivateKeyJwtAssertion({
      clientId: client.clientId,
      assertionType: input.client_assertion_type,
      assertion: input.client_assertion,
      jwksUri: client.jwksUri,
      jwksJson: client.jwksJson,
      issuerOrigin,
    });
    return;
  }

  if (client.clientSecretHash) {
    if (!input.client_secret) {
      throw new AppError(
        "client_secret is required for confidential clients",
        401,
        "INVALID_CLIENT",
      );
    }
    const providedHash = sha256Hex(input.client_secret);
    if (!constantTimeEqual(providedHash, client.clientSecretHash)) {
      throw new AppError("Invalid client_secret", 401, "INVALID_CLIENT");
    }
  }
}

export class OAuthService {
  static pruneExpiredArtifacts(): void {
    const now = Date.now();
    db.delete(oauthConsentRequests)
      .where(lt(oauthConsentRequests.expiresAt, now))
      .run();
    db.delete(oauthAuthCodes)
      .where(lt(oauthAuthCodes.expiresAt, now))
      .run();
    OAuthService.pruneStaleDcrClients();
  }

  /**
   * Removes unused dynamic client registrations older than maxAgeMs that have
   * zero issued tokens and zero pending consent requests, preventing bot DCR
   * scans from permanently exhausting MAX_REGISTERED_CLIENTS.
   */
  static pruneStaleDcrClients(maxAgeMs = 7 * 24 * 60 * 60 * 1000): number {
    const cutoff = Date.now() - maxAgeMs;
    const oldClients = db
      .select({ clientId: oauthClients.clientId })
      .from(oauthClients)
      .where(lt(oauthClients.createdAt, cutoff))
      .all();

    if (oldClients.length === 0) return 0;

    const activeTokenClientIds = new Set(
      db
        .select({ clientId: oauthTokens.clientId })
        .from(oauthTokens)
        .all()
        .map((r) => r.clientId),
    );
    const pendingConsentClientIds = new Set(
      db
        .select({ clientId: oauthConsentRequests.clientId })
        .from(oauthConsentRequests)
        .all()
        .map((r) => r.clientId),
    );

    const staleIds = oldClients
      .map((c) => c.clientId)
      .filter(
        (id) =>
          !activeTokenClientIds.has(id) && !pendingConsentClientIds.has(id),
      );

    if (staleIds.length === 0) return 0;

    const res = db
      .delete(oauthClients)
      .where(inArray(oauthClients.clientId, staleIds))
      .run();
    return res.changes;
  }

  static getProtectedResourceMetadata(
    readonly = false,
    customDomain?: CustomDomainContext,
  ) {
    if (customDomain) {
      const ep = customDomain.endpoint;
      return {
        resource: `${customDomain.origin}/mcp`,
        authorization_servers: [customDomain.origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ep.readonlyOnly ? [McpScope.READ] : [...MCP_SCOPES],
        resource_name: `PrivateMCP — ${ep.name}`,
      };
    }

    const resourceUrl = readonly
      ? `${CONFIG.PUBLIC_URL}/mcp-readonly`
      : `${CONFIG.PUBLIC_URL}/mcp`;

    return {
      resource: resourceUrl,
      authorization_servers: [CONFIG.PUBLIC_URL],
      bearer_methods_supported: ["header"],
      scopes_supported: readonly ? [McpScope.READ] : [...MCP_SCOPES],
      resource_name: readonly ? "PrivateMCP (Read-Only)" : "PrivateMCP",
    };
  }

  static getProtectedResourceMetadataBySlug(slug: string) {
    const endpoint = EndpointsService.getActiveBySlug(slug);
    return {
      resource: endpoint.resourceUrl,
      authorization_servers: [CONFIG.PUBLIC_URL],
      bearer_methods_supported: ["header"],
      scopes_supported: endpoint.readonlyOnly
        ? [McpScope.READ]
        : [...MCP_SCOPES],
      resource_name: `PrivateMCP — ${endpoint.name}`,
    };
  }

  static getAuthorizationServerMetadataBySlug(slug: string) {
    EndpointsService.getActiveBySlug(slug);
    return OAuthService.getAuthorizationServerMetadata();
  }

  static getAuthorizationServerMetadata(issuerOrigin?: string) {
    const issuer = (issuerOrigin || CONFIG.PUBLIC_URL).replace(/\/+$/, "");
    return {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      registration_endpoint: `${issuer}/oauth/register`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: [
        "none",
        "client_secret_post",
        "client_secret_basic",
        "private_key_jwt",
      ],
      token_endpoint_auth_signing_alg_values_supported:
        ALLOWED_CLIENT_ASSERTION_ALGS,
      revocation_endpoint_auth_methods_supported: [
        "none",
        "client_secret_post",
        "client_secret_basic",
        "private_key_jwt",
      ],
      scopes_supported: [...MCP_SCOPES],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
    };
  }

  static registerClient(input: RegisterClientInput) {
    let totalClients =
      db.select({ c: count() }).from(oauthClients).get()?.c ?? 0;
    if (totalClients >= Math.floor(CONFIG.MCP.MAX_REGISTERED_CLIENTS * 0.8)) {
      OAuthService.pruneStaleDcrClients(24 * 60 * 60 * 1000);
      totalClients = db.select({ c: count() }).from(oauthClients).get()?.c ?? 0;
    }
    if (totalClients >= CONFIG.MCP.MAX_REGISTERED_CLIENTS) {
      throw new AppError(
        "Maximum number of registered OAuth clients reached. Delete unused clients in Dashboard.",
        429,
        "CLIENT_LIMIT_REACHED",
      );
    }

    const now = Date.now();
    const clientId = randomId("mcp_cli");
    const requestedAuthMethod = input.token_endpoint_auth_method ?? "none";
    const authMethod =
      requestedAuthMethod === "client_secret_post" ||
      requestedAuthMethod === "client_secret_basic"
        ? requestedAuthMethod
        : "none";
    const clientSecret =
      authMethod === "none" ? null : `mcp_sec_${randomToken(24)}`;
    const clientName = input.client_name?.trim() || "MCP Client";
    const grantTypes =
      input.grant_types && input.grant_types.length > 0
        ? input.grant_types
        : ["authorization_code", "refresh_token"];
    const responseTypes =
      input.response_types && input.response_types.length > 0
        ? input.response_types
        : ["code"];
    const scope = input.scope?.trim() || MCP_SCOPES.join(" ");

    db.insert(oauthClients)
      .values({
        clientId,
        clientSecretHash: clientSecret ? sha256Hex(clientSecret) : null,
        clientName,
        redirectUrisJson: JSON.stringify(input.redirect_uris),
        grantTypesJson: JSON.stringify(grantTypes),
        responseTypesJson: JSON.stringify(responseTypes),
        tokenEndpointAuthMethod: authMethod,
        scope,
        createdAt: now,
      })
      .run();

    AuditService.recordAuthEvent({
      action: "oauth.client.registered",
      authType: AuditAuthType.OAUTH,
      status: AuditStatus.SUCCESS,
      clientId,
      clientName,
      targetType: "oauth_client",
      targetId: clientId,
      details: {
        authMethod,
        redirectUris: input.redirect_uris,
        scope,
      },
    });

    return {
      client_id: clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      client_id_issued_at: Math.floor(now / 1000),
      client_name: clientName,
      redirect_uris: input.redirect_uris,
      grant_types: grantTypes,
      response_types: responseTypes,
      token_endpoint_auth_method: authMethod,
      scope,
    };
  }

  static async createConsentRequest(params: {
    clientId: string;
    redirectUri: string;
    responseType: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    scope?: string;
    state?: string;
    resource?: string;
    customDomain?: CustomDomainContext;
  }): Promise<{ consentId: string }> {
    if (params.responseType !== "code") {
      throw new AppError(
        "Unsupported response_type; must be 'code'",
        400,
        "UNSUPPORTED_RESPONSE_TYPE",
      );
    }
    if (!params.codeChallenge || params.codeChallengeMethod !== "S256") {
      throw new AppError(
        "PKCE with code_challenge_method=S256 is required (OAuth 2.1)",
        400,
        "INVALID_REQUEST",
      );
    }
    if (!isValidOAuthRedirectUri(params.redirectUri)) {
      throw new AppError(
        "Invalid redirect_uri scheme",
        400,
        "INVALID_REDIRECT_URI",
      );
    }

    const validatedResource = validateAllowedResource(
      params.resource,
      params.customDomain,
    );
    const issuerOrigin = params.customDomain?.origin ?? CONFIG.PUBLIC_URL;

    let client = db
      .select()
      .from(oauthClients)
      .where(eq(oauthClients.clientId, params.clientId))
      .get();

    // Support OAuth Client ID Metadata Documents (CIMD)
    if (!client && isCimdClientId(params.clientId)) {
      let totalClients =
        db.select({ c: count() }).from(oauthClients).get()?.c ?? 0;
      if (totalClients >= CONFIG.MCP.MAX_REGISTERED_CLIENTS) {
        OAuthService.pruneStaleDcrClients();
        totalClients =
          db.select({ c: count() }).from(oauthClients).get()?.c ?? 0;
      }
      if (totalClients >= CONFIG.MCP.MAX_REGISTERED_CLIENTS) {
        throw new AppError(
          "Maximum registered OAuth clients limit reached. Remove unused clients in the Dashboard.",
          429,
          "CLIENT_LIMIT_REACHED",
        );
      }
      const cimd = await fetchCimdDocument(params.clientId);
      const now = Date.now();
      const jwksJson = cimd.jwks ? JSON.stringify(cimd.jwks) : null;
      db.insert(oauthClients)
        .values({
          clientId: cimd.client_id,
          clientSecretHash: null,
          clientName: cimd.client_name || "MCP Client",
          redirectUrisJson: JSON.stringify(cimd.redirect_uris),
          grantTypesJson: JSON.stringify(
            cimd.grant_types ?? ["authorization_code", "refresh_token"],
          ),
          responseTypesJson: JSON.stringify(cimd.response_types ?? ["code"]),
          tokenEndpointAuthMethod: cimd.token_endpoint_auth_method,
          jwksUri: cimd.jwks_uri ?? null,
          jwksJson,
          scope: cimd.scope?.trim() || MCP_SCOPES.join(" "),
          createdAt: now,
        })
        .onConflictDoUpdate({
          target: oauthClients.clientId,
          set: {
            clientName: cimd.client_name || "MCP Client",
            redirectUrisJson: JSON.stringify(cimd.redirect_uris),
            tokenEndpointAuthMethod: cimd.token_endpoint_auth_method,
            jwksUri: cimd.jwks_uri ?? null,
            jwksJson,
          },
        })
        .run();

      client = db
        .select()
        .from(oauthClients)
        .where(eq(oauthClients.clientId, params.clientId))
        .get();
    }

    // Restore a previously issued public DCR client_id (mcp_cli_*) if the server DB was
    // recreated while a remote MCP client still caches its registered client_id.
    if (!client && PRIVATEMCP_DCR_ID_RE.test(params.clientId)) {
      const totalClients =
        db.select({ c: count() }).from(oauthClients).get()?.c ?? 0;
      if (totalClients < CONFIG.MCP.MAX_REGISTERED_CLIENTS) {
        const now = Date.now();
        db.insert(oauthClients)
          .values({
            clientId: params.clientId,
            clientSecretHash: null,
            clientName: inferClientNameFromRedirect(params.redirectUri),
            redirectUrisJson: JSON.stringify([params.redirectUri]),
            grantTypesJson: JSON.stringify(["authorization_code", "refresh_token"]),
            responseTypesJson: JSON.stringify(["code"]),
            tokenEndpointAuthMethod: "none",
            scope: MCP_SCOPES.join(" "),
            createdAt: now,
          })
          .onConflictDoNothing()
          .run();

        client = db
          .select()
          .from(oauthClients)
          .where(eq(oauthClients.clientId, params.clientId))
          .get();
      }
    }

    if (!client) {
      throw new AppError("Unknown client_id", 400, "INVALID_CLIENT");
    }

    const allowedRedirects = safeJsonParse<string[]>(client.redirectUrisJson, []);
    if (!allowedRedirects.includes(params.redirectUri)) {
      throw new AppError(
        "redirect_uri does not match registered URIs",
        400,
        "INVALID_REDIRECT_URI",
      );
    }

    const now = Date.now();
    const consentId = randomId("cns");
    const requestedScopes = isReadonlyResource(validatedResource)
      ? [McpScope.READ]
      : parseScopes(params.scope || client.scope);

    db.insert(oauthConsentRequests)
      .values({
        id: consentId,
        clientId: client.clientId,
        redirectUri: params.redirectUri,
        state: params.state ?? null,
        scope: requestedScopes.join(" "),
        codeChallenge: params.codeChallenge,
        codeChallengeMethod: "S256",
        resource: validatedResource,
        issuerOrigin,
        expiresAt: now + CONFIG.MCP.CONSENT_TTL_SECONDS * 1000,
        createdAt: now,
      })
      .run();

    return { consentId };
  }

  static getConsentDetails(consentId: string): OAuthConsentDetails {
    const reqRow = db
      .select()
      .from(oauthConsentRequests)
      .where(eq(oauthConsentRequests.id, consentId))
      .get();

    if (!reqRow || reqRow.expiresAt < Date.now()) {
      throw new NotFoundError("Consent request not found or expired");
    }

    const client = db
      .select()
      .from(oauthClients)
      .where(eq(oauthClients.clientId, reqRow.clientId))
      .get();

    if (!client) {
      throw new NotFoundError("OAuth client no longer exists");
    }

    const parsedSlug = EndpointsService.parseResourceSlug(reqRow.resource);
    const resolvedEndpoint = EndpointsService.resolveBySlugOrBuiltin(parsedSlug);
    const providerIds = resolvedEndpoint?.providerIds ?? [];
    const requiresServers =
      providerIds.length === 0 || providerIds.includes("server-ops");

    const serverRows = requiresServers
      ? db
          .select()
          .from(servers)
          .where(eq(servers.enabled, true))
          .orderBy(servers.name)
          .all()
      : [];

    return {
      consentId: reqRow.id,
      clientId: client.clientId,
      clientName: client.clientName,
      redirectUri: reqRow.redirectUri,
      requestedScopes: parseScopes(reqRow.scope),
      resource: reqRow.resource,
      readonlyResource: isReadonlyResource(reqRow.resource),
      endpointSlug:
        resolvedEndpoint && !resolvedEndpoint.isBuiltin
          ? resolvedEndpoint.slug
          : parsedSlug,
      endpointName: resolvedEndpoint?.name ?? "Default Full Access",
      providerIds,
      requiresServers,
      servers: serverRows.map((s) => ({
        id: s.id,
        name: s.name,
        description: s.description,
        driver: s.driver,
        host: s.host,
        port: s.port,
        username: s.username,
        authType: s.authType,
        hasCredential: Boolean(s.encryptedCredential),
        hostKeyFingerprint: s.hostKeyFingerprint,
        guardrailsEnabled: s.guardrailsEnabled,
        allowedPaths: safeJsonParse<string[]>(s.allowedPathsJson, []),
        blockedPaths: safeJsonParse<string[]>(s.blockedPathsJson, []),
        blockedCommands: safeJsonParse<string[]>(s.blockedCommandsJson, []),
        tags: safeJsonParse<string[]>(s.tagsJson, []),
        status: s.status,
        lastCheckedAt: s.lastCheckedAt,
        lastError: s.lastError,
        osInfo: s.osInfo,
        enabled: s.enabled,
        createdAt: s.createdAt,
        updatedAt: s.updatedAt,
      })),
    };
  }

  static handleConsentDecision(
    input: ConsentDecisionInput,
    user: UserProfile,
  ): { redirectTo: string } {
    const reqRow = db
      .select()
      .from(oauthConsentRequests)
      .where(eq(oauthConsentRequests.id, input.consentId))
      .get();

    if (!reqRow || reqRow.expiresAt < Date.now()) {
      throw new NotFoundError("Consent request not found or expired");
    }

    if (!isValidOAuthRedirectUri(reqRow.redirectUri)) {
      throw new AppError("Unsafe redirect_uri", 400, "INVALID_REDIRECT_URI");
    }

    const redirectUrl = new URL(reqRow.redirectUri);
    redirectUrl.searchParams.set("iss", reqRow.issuerOrigin || CONFIG.PUBLIC_URL);
    if (reqRow.state) {
      redirectUrl.searchParams.set("state", reqRow.state);
    }

    const endpointSlug = EndpointsService.parseResourceSlug(reqRow.resource);
    const consentClient = db
      .select({ clientName: oauthClients.clientName })
      .from(oauthClients)
      .where(eq(oauthClients.clientId, reqRow.clientId))
      .get();
    const resolvedClientName = consentClient?.clientName ?? reqRow.clientId;

    if (!input.approved) {
      db.delete(oauthConsentRequests)
        .where(eq(oauthConsentRequests.id, reqRow.id))
        .run();

      AuditService.recordAuthEvent({
        action: "oauth.consent.denied",
        authType: AuditAuthType.SESSION,
        status: AuditStatus.DENIED,
        userId: user.id,
        userName: user.name,
        clientId: reqRow.clientId,
        clientName: resolvedClientName,
        endpointSlug,
        targetType: "oauth_client",
        targetId: reqRow.clientId,
        details: { resource: reqRow.resource },
      });

      redirectUrl.searchParams.set("error", "access_denied");
      redirectUrl.searchParams.set(
        "error_description",
        "User denied MCP authorization request",
      );
      return { redirectTo: redirectUrl.toString() };
    }

    // RBAC: VIEWER users can only grant mcp:read; only ADMIN/OPERATOR can grant mutating scopes
    let effectiveScopes = isReadonlyResource(reqRow.resource)
      ? [McpScope.READ]
      : input.scopes.length > 0
        ? Array.from(new Set(input.scopes))
        : [McpScope.READ];

    if (user.role === UserRole.VIEWER) {
      effectiveScopes = [McpScope.READ];
    }

    const rawCode = randomToken(32);
    const now = Date.now();

    db.transaction((tx) => {
      tx.delete(oauthConsentRequests)
        .where(eq(oauthConsentRequests.id, reqRow.id))
        .run();

      tx.insert(oauthAuthCodes)
        .values({
          codeHash: sha256Hex(rawCode),
          clientId: reqRow.clientId,
          userId: user.id,
          redirectUri: reqRow.redirectUri,
          scope: effectiveScopes.join(" "),
          allowedServerIdsJson: JSON.stringify(
            Array.from(new Set(input.allowedServerIds)),
          ),
          codeChallenge: reqRow.codeChallenge,
          codeChallengeMethod: reqRow.codeChallengeMethod,
          resource: reqRow.resource,
          issuerOrigin: reqRow.issuerOrigin,
          expiresAt: now + CONFIG.MCP.AUTH_CODE_TTL_SECONDS * 1000,
          usedAt: null,
          createdAt: now,
        })
        .run();
    });

    redirectUrl.searchParams.set("code", rawCode);

    AuditService.recordAuthEvent({
      action: "oauth.consent.approved",
      authType: AuditAuthType.SESSION,
      status: AuditStatus.SUCCESS,
      userId: user.id,
      userName: user.name,
      clientId: reqRow.clientId,
      clientName: resolvedClientName,
      endpointSlug,
      targetType: "oauth_client",
      targetId: reqRow.clientId,
      details: {
        scopes: effectiveScopes,
        allowedServerIds: Array.from(new Set(input.allowedServerIds)),
        resource: reqRow.resource,
      },
    });

    return { redirectTo: redirectUrl.toString() };
  }

  static async exchangeToken(
    input: TokenRequestInput,
    customDomain?: CustomDomainContext,
  ) {
    const now = Date.now();
    const requestIssuerOrigin = (
      customDomain?.origin ?? CONFIG.PUBLIC_URL
    ).replace(/\/+$/, "");
    const resolvedClientId =
      input.client_id ||
      (input.client_assertion
        ? extractClientIdFromAssertion(input.client_assertion)
        : undefined);
    const effectiveInput: TokenRequestInput = {
      ...input,
      client_id: resolvedClientId,
    };

    if (effectiveInput.grant_type === "authorization_code") {
      if (
        !effectiveInput.code ||
        !effectiveInput.code_verifier ||
        !effectiveInput.redirect_uri
      ) {
        throw new AppError(
          "Missing required parameters: code, code_verifier, redirect_uri",
          400,
          "INVALID_REQUEST",
        );
      }
      if (!effectiveInput.client_id) {
        throw new AppError(
          "Missing required parameter: client_id",
          400,
          "INVALID_CLIENT",
        );
      }

      const codeRow = db
        .select()
        .from(oauthAuthCodes)
        .where(eq(oauthAuthCodes.codeHash, sha256Hex(effectiveInput.code)))
        .get();

      if (!codeRow || codeRow.usedAt !== null || codeRow.expiresAt < now) {
        throw new AppError(
          "Invalid or expired authorization code",
          400,
          "INVALID_GRANT",
        );
      }

      if (
        codeRow.issuerOrigin &&
        normalizeResourceUrl(codeRow.issuerOrigin) !== requestIssuerOrigin
      ) {
        throw new AppError(
          "Authorization code was issued for a different host",
          400,
          "INVALID_GRANT",
        );
      }

      const client = db
        .select()
        .from(oauthClients)
        .where(eq(oauthClients.clientId, codeRow.clientId))
        .get();
      if (!client) {
        throw new AppError("Unknown OAuth client", 400, "INVALID_CLIENT");
      }

      await verifyClientAuthentication(
        client,
        effectiveInput,
        requestIssuerOrigin,
      );

      if (effectiveInput.redirect_uri !== codeRow.redirectUri) {
        throw new AppError("redirect_uri mismatch", 400, "INVALID_GRANT");
      }

      const computedChallenge = sha256Base64Url(effectiveInput.code_verifier);
      if (!constantTimeEqual(computedChallenge, codeRow.codeChallenge)) {
        throw new AppError(
          "PKCE code_verifier verification failed",
          400,
          "INVALID_GRANT",
        );
      }

      // RFC 8707 strict resource binding — NEVER allow upgrading /mcp-readonly -> /mcp or switching domains
      const requestedResource = effectiveInput.resource
        ? validateAllowedResource(effectiveInput.resource, customDomain)
        : null;
      if (
        codeRow.resource &&
        requestedResource &&
        normalizeResourceUrl(codeRow.resource) !==
          normalizeResourceUrl(requestedResource)
      ) {
        throw new AppError(
          "Token resource parameter does not match authorization request resource",
          400,
          "INVALID_TARGET",
        );
      }

      const boundResource =
        codeRow.resource ?? requestedResource ?? `${requestIssuerOrigin}/mcp`;
      const effectiveScope = isReadonlyResource(boundResource)
        ? McpScope.READ
        : codeRow.scope;

      const tokenId = randomId("tok");
      const accessToken = `amcp_at_${randomToken(32)}`;
      const refreshToken = `amcp_rt_${randomToken(32)}`;

      db.transaction((tx) => {
        tx.update(oauthAuthCodes)
          .set({ usedAt: now })
          .where(eq(oauthAuthCodes.codeHash, codeRow.codeHash))
          .run();

        tx.insert(oauthTokens)
          .values({
            id: tokenId,
            accessTokenHash: sha256Hex(accessToken),
            refreshTokenHash: sha256Hex(refreshToken),
            clientId: codeRow.clientId,
            userId: codeRow.userId,
            scope: effectiveScope,
            allowedServerIdsJson: codeRow.allowedServerIdsJson,
            resource: boundResource,
            expiresAt: now + CONFIG.MCP.ACCESS_TOKEN_TTL_SECONDS * 1000,
            refreshExpiresAt: now + CONFIG.MCP.REFRESH_TOKEN_TTL_SECONDS * 1000,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: now,
          })
          .run();
      });

      AuditService.recordAuthEvent({
        action: "oauth.token.issued",
        authType: AuditAuthType.OAUTH,
        status: AuditStatus.SUCCESS,
        userId: codeRow.userId,
        clientId: codeRow.clientId,
        clientName: client.clientName,
        tokenId,
        endpointSlug: EndpointsService.parseResourceSlug(boundResource),
        targetType: "oauth_token",
        targetId: tokenId,
        details: { scope: effectiveScope, resource: boundResource },
      });

      return {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: CONFIG.MCP.ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: refreshToken,
        scope: effectiveScope,
      };
    }

    // grant_type === "refresh_token"
    if (!input.refresh_token) {
      throw new AppError("Missing refresh_token", 400, "INVALID_REQUEST");
    }

    const oldToken = db
      .select()
      .from(oauthTokens)
      .where(eq(oauthTokens.refreshTokenHash, sha256Hex(input.refresh_token)))
      .get();

    if (!oldToken) {
      throw new AppError("Invalid refresh_token", 400, "INVALID_GRANT");
    }

    // OAuth 2.1 Refresh Token Reuse Detection: if a rotated/revoked token is replayed,
    // revoke all active tokens for this (clientId, userId) session family.
    if (oldToken.revokedAt !== null) {
      db.update(oauthTokens)
        .set({ revokedAt: now })
        .where(
          and(
            eq(oauthTokens.clientId, oldToken.clientId),
            eq(oauthTokens.userId, oldToken.userId),
            isNull(oauthTokens.revokedAt),
          ),
        )
        .run();

      const reuseClient = db
        .select({ clientName: oauthClients.clientName })
        .from(oauthClients)
        .where(eq(oauthClients.clientId, oldToken.clientId))
        .get();

      AuditService.recordAuthEvent({
        action: "oauth.refresh.reuse_detected",
        authType: AuditAuthType.OAUTH,
        status: AuditStatus.DENIED,
        userId: oldToken.userId,
        clientId: oldToken.clientId,
        clientName: reuseClient?.clientName ?? oldToken.clientId,
        tokenId: oldToken.id,
        endpointSlug: EndpointsService.parseResourceSlug(oldToken.resource),
        targetType: "oauth_token",
        targetId: oldToken.id,
        errorMessage: "Refresh token reuse detected; session family revoked",
      });

      throw new AppError(
        "Refresh token reuse detected; session revoked",
        400,
        "INVALID_GRANT",
      );
    }

    if (
      oldToken.refreshExpiresAt !== null &&
      oldToken.refreshExpiresAt < now
    ) {
      throw new AppError("Expired refresh_token", 400, "INVALID_GRANT");
    }

    const client = db
      .select()
      .from(oauthClients)
      .where(eq(oauthClients.clientId, oldToken.clientId))
      .get();
    if (!client) {
      throw new AppError("Unknown OAuth client", 400, "INVALID_CLIENT");
    }

    await verifyClientAuthentication(
      client,
      effectiveInput,
      requestIssuerOrigin,
    );

    if (oldToken.resource) {
      const boundTarget = EndpointsService.resolveResourceTarget(
        oldToken.resource,
      );
      const tokenDomain = boundTarget?.customDomain ?? null;
      const reqDomain = customDomain?.hostname ?? null;
      if (tokenDomain !== reqDomain) {
        throw new AppError(
          "Refresh token cannot be exchanged on a different host",
          400,
          "INVALID_GRANT",
        );
      }
    }

    if (
      input.resource &&
      oldToken.resource &&
      normalizeResourceUrl(input.resource) !==
        normalizeResourceUrl(oldToken.resource)
    ) {
      throw new AppError(
        "Refresh resource parameter does not match original token resource",
        400,
        "INVALID_TARGET",
      );
    }

    const newTokenId = randomId("tok");
    const newAccessToken = `amcp_at_${randomToken(32)}`;
    const newRefreshToken = `amcp_rt_${randomToken(32)}`;

    db.transaction((tx) => {
      tx.update(oauthTokens)
        .set({ revokedAt: now })
        .where(eq(oauthTokens.id, oldToken.id))
        .run();

      tx.insert(oauthTokens)
        .values({
          id: newTokenId,
          accessTokenHash: sha256Hex(newAccessToken),
          refreshTokenHash: sha256Hex(newRefreshToken),
          clientId: oldToken.clientId,
          userId: oldToken.userId,
          scope: oldToken.scope,
          allowedServerIdsJson: oldToken.allowedServerIdsJson,
          resource: oldToken.resource,
          expiresAt: now + CONFIG.MCP.ACCESS_TOKEN_TTL_SECONDS * 1000,
          refreshExpiresAt: now + CONFIG.MCP.REFRESH_TOKEN_TTL_SECONDS * 1000,
          revokedAt: null,
          lastUsedAt: null,
          createdAt: now,
        })
        .run();
    });

    AuditService.recordAuthEvent({
      action: "oauth.token.refreshed",
      authType: AuditAuthType.OAUTH,
      status: AuditStatus.SUCCESS,
      userId: oldToken.userId,
      clientId: oldToken.clientId,
      clientName: client.clientName,
      tokenId: newTokenId,
      endpointSlug: EndpointsService.parseResourceSlug(oldToken.resource),
      targetType: "oauth_token",
      targetId: newTokenId,
      details: { previousTokenId: oldToken.id, resource: oldToken.resource },
    });

    return {
      access_token: newAccessToken,
      token_type: "Bearer",
      expires_in: CONFIG.MCP.ACCESS_TOKEN_TTL_SECONDS,
      refresh_token: newRefreshToken,
      scope: oldToken.scope,
    };
  }

  static verifyAccessToken(rawToken: string): VerifiedMcpToken {
    const now = Date.now();
    const row = db
      .select()
      .from(oauthTokens)
      .where(eq(oauthTokens.accessTokenHash, sha256Hex(rawToken)))
      .get();

    if (!row || row.revokedAt !== null || row.expiresAt < now) {
      throw new UnauthorizedError("Invalid, revoked, or expired MCP access token");
    }

    const client = db
      .select()
      .from(oauthClients)
      .where(eq(oauthClients.clientId, row.clientId))
      .get();
    const user = db
      .select()
      .from(users)
      .where(eq(users.id, row.userId))
      .get();

    db.update(oauthTokens)
      .set({ lastUsedAt: now })
      .where(eq(oauthTokens.id, row.id))
      .run();

    return {
      authType: McpAuthType.OAUTH,
      tokenId: row.id,
      clientId: row.clientId,
      clientName: client?.clientName ?? row.clientId,
      userId: row.userId,
      userName: user?.name ?? "Unknown User",
      userEmail: user?.email ?? null,
      scopes: parseScopes(row.scope),
      allowedServerIds: safeJsonParse<string[]>(row.allowedServerIdsJson, []),
      allowedModules: [],
      resource: row.resource,
      expiresAt: row.expiresAt,
    };
  }

  static revokeByRawToken(rawToken: string): void {
    const hash = sha256Hex(rawToken);
    const now = Date.now();
    db.update(oauthTokens)
      .set({ revokedAt: now })
      .where(eq(oauthTokens.accessTokenHash, hash))
      .run();
    db.update(oauthTokens)
      .set({ revokedAt: now })
      .where(eq(oauthTokens.refreshTokenHash, hash))
      .run();
  }

  static revokeTokenById(tokenId: string, actor: UserProfile): void {
    const existing = db
      .select()
      .from(oauthTokens)
      .where(eq(oauthTokens.id, tokenId))
      .get();

    if (!existing) {
      throw new NotFoundError("Token not found");
    }

    if (actor.role !== UserRole.ADMIN && existing.userId !== actor.id) {
      throw new ForbiddenError("You can only revoke your own tokens");
    }

    const now = Date.now();
    db.update(oauthTokens)
      .set({ revokedAt: now })
      .where(eq(oauthTokens.id, tokenId))
      .run();

    sseManager.sendToUserAndAdmins(existing.userId, SseEventType.TOKEN_REVOKED, {
      tokenId,
    });

    AuditService.recordAdminMutation({
      actor,
      action: "oauth.token.revoked",
      targetType: "oauth_token",
      targetId: tokenId,
      endpointSlug: EndpointsService.parseResourceSlug(existing.resource),
      details: { clientId: existing.clientId, tokenOwnerId: existing.userId },
    });
  }

  static listClients(): OAuthClientRecord[] {
    const rows = db
      .select()
      .from(oauthClients)
      .orderBy(desc(oauthClients.createdAt))
      .all();

    return rows.map((r) => ({
      clientId: r.clientId,
      clientName: r.clientName,
      redirectUris: safeJsonParse<string[]>(r.redirectUrisJson, []),
      grantTypes: safeJsonParse<string[]>(r.grantTypesJson, []),
      scope: r.scope,
      createdAt: r.createdAt,
    }));
  }

  static deleteClient(clientId: string): void {
    const now = Date.now();
    const affectedUserIds = db.transaction((tx) => {
      const owners = tx
        .select({ userId: oauthTokens.userId })
        .from(oauthTokens)
        .where(
          and(
            eq(oauthTokens.clientId, clientId),
            isNull(oauthTokens.revokedAt),
          ),
        )
        .all()
        .map((r) => r.userId);

      tx.update(oauthTokens)
        .set({ revokedAt: now })
        .where(eq(oauthTokens.clientId, clientId))
        .run();
      tx.delete(oauthAuthCodes)
        .where(eq(oauthAuthCodes.clientId, clientId))
        .run();
      tx.delete(oauthConsentRequests)
        .where(eq(oauthConsentRequests.clientId, clientId))
        .run();
      tx.delete(oauthClients)
        .where(eq(oauthClients.clientId, clientId))
        .run();

      return owners;
    });

    sseManager.sendToUsersAndAdmins(
      affectedUserIds,
      SseEventType.TOKEN_REVOKED,
      { clientId },
    );
  }

  static listTokens(actor: UserProfile): OAuthTokenRecord[] {
    const baseQuery = db
      .select()
      .from(oauthTokens)
      .orderBy(desc(oauthTokens.createdAt))
      .limit(100);

    const rows =
      actor.role === UserRole.ADMIN
        ? baseQuery.all()
        : db
            .select()
            .from(oauthTokens)
            .where(eq(oauthTokens.userId, actor.id))
            .orderBy(desc(oauthTokens.createdAt))
            .limit(100)
            .all();

    const clientMap = new Map(
      db.select().from(oauthClients).all().map((c) => [c.clientId, c.clientName]),
    );
    const userMap = new Map(
      db.select().from(users).all().map((u) => [u.id, u]),
    );

    return rows.map((r) => {
      const u = userMap.get(r.userId);
      return {
        id: r.id,
        clientId: r.clientId,
        clientName: clientMap.get(r.clientId) ?? r.clientId,
        userId: r.userId,
        userName: u?.name ?? "Unknown",
        userEmail: u?.email ?? null,
        scopes: parseScopes(r.scope),
        allowedServerIds: safeJsonParse<string[]>(r.allowedServerIdsJson, []),
        resource: r.resource,
        expiresAt: r.expiresAt,
        refreshExpiresAt: r.refreshExpiresAt,
        revokedAt: r.revokedAt,
        lastUsedAt: r.lastUsedAt,
        createdAt: r.createdAt,
      };
    });
  }

  static countActiveTokens(): number {
    const now = Date.now();
    const rows = db
      .select({
        expiresAt: oauthTokens.expiresAt,
        refreshExpiresAt: oauthTokens.refreshExpiresAt,
      })
      .from(oauthTokens)
      .where(isNull(oauthTokens.revokedAt))
      .all();
    return rows.filter(
      (r) =>
        r.expiresAt > now ||
        (r.refreshExpiresAt !== null && r.refreshExpiresAt > now),
    ).length;
  }
}
