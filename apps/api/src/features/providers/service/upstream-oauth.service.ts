import { and, eq, gt, isNull, lt } from "drizzle-orm";
import {
  AuditAuthType,
  AuditCategory,
  AuditStatus,
  SseEventType,
  UpstreamAuthType,
  UpstreamOAuthStatus,
  UpstreamTransport,
  type UpstreamOAuthAuthorizeResponse,
  type UpstreamOAuthConfigInput,
  type UpstreamOAuthSummary,
  type UserProfile,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import {
  decryptSecret,
  encryptSecret,
  randomToken,
  sha256Base64Url,
  sha256Hex,
} from "../../../common/crypto/index.js";
import { db } from "../../../common/db/index.js";
import { AppError, NotFoundError } from "../../../common/errors/index.js";
import { createScopedLogger } from "../../../common/logger/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import { AuditService } from "../../audit/service/audit.service.js";
import {
  assertSafeUpstreamUrl,
  assertSafeUpstreamUrlSyntax,
  ssrfSafeFetch,
} from "../drivers/ssrf.js";
import { upstreamHttpPool } from "../drivers/upstream-http.driver.js";
import { mcpProviders, upstreamOAuthStates } from "../schema/providers.schema.js";

const log = createScopedLogger("UpstreamOAuth");

const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const TOKEN_REFRESH_SKEW_MS = 60 * 1000;
const OAUTH_FETCH_TIMEOUT_MS = 15_000;
const MAX_OAUTH_RESPONSE_BYTES = 256 * 1024;

export type OAuthTokenEndpointAuthMethod =
  | "client_secret_basic"
  | "client_secret_post"
  | "none";

export interface EncryptedProviderAuthPayload {
  authSecret?: string;
  customHeaders?: Record<string, string>;
  oauthClientSecret?: string;
  oauthAccessToken?: string;
  oauthRefreshToken?: string;
}

export interface StoredUpstreamOAuthMeta {
  status: UpstreamOAuthStatus;
  issuerUrl?: string | null;
  authorizationUrl?: string | null;
  tokenUrl?: string | null;
  registrationUrl?: string | null;
  clientId?: string | null;
  scopes?: string | null;
  audience?: string | null;
  tokenEndpointAuthMethod?: OAuthTokenEndpointAuthMethod | null;
  tokenExpiresAt?: number | null;
  connectedAt?: number | null;
  lastError?: string | null;
  dynamicClientRegistered?: boolean;
}

type ProviderRow = typeof mcpProviders.$inferSelect;

export function isOAuthUpstreamAuthType(authType: UpstreamAuthType): boolean {
  return (
    authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS ||
    authType === UpstreamAuthType.OAUTH2_AUTH_CODE
  );
}

export function decryptProviderAuthPayload(
  encryptedAuthJson: string | null | undefined,
): EncryptedProviderAuthPayload {
  if (!encryptedAuthJson) return {};
  try {
    return JSON.parse(
      decryptSecret(encryptedAuthJson),
    ) as EncryptedProviderAuthPayload;
  } catch {
    return {};
  }
}

export function encryptProviderAuthPayload(
  payload: EncryptedProviderAuthPayload,
): string | null {
  const cleaned: EncryptedProviderAuthPayload = {};
  if (payload.authSecret) cleaned.authSecret = payload.authSecret;
  if (
    payload.customHeaders &&
    Object.keys(payload.customHeaders).length > 0
  ) {
    cleaned.customHeaders = payload.customHeaders;
  }
  if (payload.oauthClientSecret) {
    cleaned.oauthClientSecret = payload.oauthClientSecret;
  }
  if (payload.oauthAccessToken) {
    cleaned.oauthAccessToken = payload.oauthAccessToken;
  }
  if (payload.oauthRefreshToken) {
    cleaned.oauthRefreshToken = payload.oauthRefreshToken;
  }
  if (Object.keys(cleaned).length === 0) return null;
  return encryptSecret(JSON.stringify(cleaned));
}

export function parseStoredOAuthMeta(
  oauthMetaJson: string | null | undefined,
): StoredUpstreamOAuthMeta {
  if (!oauthMetaJson) {
    return { status: UpstreamOAuthStatus.NOT_CONFIGURED };
  }
  try {
    const parsed = JSON.parse(oauthMetaJson) as Partial<StoredUpstreamOAuthMeta>;
    return {
      status: parsed.status ?? UpstreamOAuthStatus.NOT_CONFIGURED,
      issuerUrl: parsed.issuerUrl ?? null,
      authorizationUrl: parsed.authorizationUrl ?? null,
      tokenUrl: parsed.tokenUrl ?? null,
      registrationUrl: parsed.registrationUrl ?? null,
      clientId: parsed.clientId ?? null,
      scopes: parsed.scopes ?? null,
      audience: parsed.audience ?? null,
      tokenEndpointAuthMethod: parsed.tokenEndpointAuthMethod ?? null,
      tokenExpiresAt: parsed.tokenExpiresAt ?? null,
      connectedAt: parsed.connectedAt ?? null,
      lastError: parsed.lastError ?? null,
      dynamicClientRegistered: Boolean(parsed.dynamicClientRegistered),
    };
  } catch {
    return { status: UpstreamOAuthStatus.NOT_CONFIGURED };
  }
}

export function toUpstreamOAuthSummary(
  row: ProviderRow,
): UpstreamOAuthSummary | null {
  if (!isOAuthUpstreamAuthType(row.authType)) {
    return null;
  }
  const meta = parseStoredOAuthMeta(row.oauthMetaJson);
  const secrets = decryptProviderAuthPayload(row.encryptedAuthJson);
  const hasAccessToken = Boolean(secrets.oauthAccessToken);
  const hasRefreshToken = Boolean(secrets.oauthRefreshToken);

  let effectiveStatus = meta.status;
  if (
    effectiveStatus === UpstreamOAuthStatus.CONNECTED &&
    meta.tokenExpiresAt &&
    meta.tokenExpiresAt <= Date.now() &&
    !hasRefreshToken &&
    row.authType === UpstreamAuthType.OAUTH2_AUTH_CODE
  ) {
    effectiveStatus = UpstreamOAuthStatus.EXPIRED;
  }

  return {
    status: effectiveStatus,
    issuerUrl: meta.issuerUrl ?? null,
    authorizationUrl: meta.authorizationUrl ?? null,
    tokenUrl: meta.tokenUrl ?? null,
    registrationUrl: meta.registrationUrl ?? null,
    clientId: meta.clientId ?? null,
    hasClientSecret: Boolean(secrets.oauthClientSecret),
    scopes: meta.scopes ?? null,
    audience: meta.audience ?? null,
    tokenExpiresAt: meta.tokenExpiresAt ?? null,
    hasAccessToken,
    hasRefreshToken,
    connectedAt: meta.connectedAt ?? null,
    lastError: meta.lastError ?? null,
    dynamicClientRegistered: Boolean(meta.dynamicClientRegistered),
  };
}

export async function assertSafeOAuthEndpointUrl(
  rawUrl: string,
  allowPrivateNetwork: boolean,
  resolveDns = true,
): Promise<URL> {
  const parsed = resolveDns
    ? await assertSafeUpstreamUrl(rawUrl, allowPrivateNetwork)
    : assertSafeUpstreamUrlSyntax(rawUrl, allowPrivateNetwork);

  if (!allowPrivateNetwork && parsed.protocol !== "https:") {
    throw new AppError(
      "OAuth 2.1 endpoints must use https:// unless 'Allow Private/LAN Network' is enabled",
      400,
      "SSRF_BLOCKED",
    );
  }
  return parsed;
}

export async function validateOAuthConfigUrls(
  oauth: UpstreamOAuthConfigInput | undefined,
  allowPrivateNetwork: boolean,
): Promise<void> {
  if (!oauth) return;
  if (oauth.issuerUrl) {
    await assertSafeOAuthEndpointUrl(oauth.issuerUrl, allowPrivateNetwork, true);
  }
  if (oauth.tokenUrl) {
    await assertSafeOAuthEndpointUrl(oauth.tokenUrl, allowPrivateNetwork, true);
  }
  if (oauth.registrationUrl) {
    await assertSafeOAuthEndpointUrl(
      oauth.registrationUrl,
      allowPrivateNetwork,
      true,
    );
  }
  if (oauth.authorizationUrl) {
    await assertSafeOAuthEndpointUrl(
      oauth.authorizationUrl,
      allowPrivateNetwork,
      false,
    );
  }
}

export function buildOAuthCallbackUrl(): string {
  const base = CONFIG.PUBLIC_URL.replace(/\/+$/, "");
  return `${base}${CONFIG.API_PREFIX}/providers/oauth/callback`;
}

function canonicalResourceUri(providerUrl: string): string {
  const parsed = new URL(providerUrl);
  const pathname = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

function trimOptional(val: string | null | undefined): string | null | undefined {
  if (val === undefined) return undefined;
  if (val === null) return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function mergeOAuthMetaOnSave(
  authType: UpstreamAuthType,
  existingMeta: StoredUpstreamOAuthMeta | null,
  input: UpstreamOAuthConfigInput | undefined,
  existingSecrets: EncryptedProviderAuthPayload,
  clearSecretConfig: boolean,
  urlChanged = false,
): {
  metaJson: string | null;
  secrets: EncryptedProviderAuthPayload;
  tokensCleared: boolean;
} {
  if (!isOAuthUpstreamAuthType(authType)) {
    const cleanedSecrets: EncryptedProviderAuthPayload = {
      authSecret: existingSecrets.authSecret,
      customHeaders: existingSecrets.customHeaders,
    };
    return { metaJson: null, secrets: cleanedSecrets, tokensCleared: false };
  }

  const base: StoredUpstreamOAuthMeta = existingMeta ?? {
    status:
      authType === UpstreamAuthType.OAUTH2_AUTH_CODE
        ? UpstreamOAuthStatus.PENDING_AUTHORIZATION
        : UpstreamOAuthStatus.NOT_CONFIGURED,
  };

  const nextIssuer = trimOptional(input?.issuerUrl);
  const nextAuthUrl = trimOptional(input?.authorizationUrl);
  const nextTokenUrl = trimOptional(input?.tokenUrl);
  const nextRegUrl = trimOptional(input?.registrationUrl);
  const nextClientId = trimOptional(input?.clientId);
  const nextScopes = trimOptional(input?.scopes);
  const nextAudience = trimOptional(input?.audience);

  const clientIdExplicitlyChanged =
    nextClientId !== undefined && nextClientId !== (base.clientId ?? null);
  const resetDcrClient =
    urlChanged &&
    Boolean(base.dynamicClientRegistered) &&
    !clientIdExplicitlyChanged;

  const clientChanged =
    urlChanged ||
    clientIdExplicitlyChanged ||
    (nextIssuer !== undefined && nextIssuer !== (base.issuerUrl ?? null)) ||
    (nextAuthUrl !== undefined &&
      nextAuthUrl !== (base.authorizationUrl ?? null)) ||
    (nextTokenUrl !== undefined && nextTokenUrl !== (base.tokenUrl ?? null)) ||
    (nextScopes !== undefined && nextScopes !== (base.scopes ?? null)) ||
    (nextAudience !== undefined && nextAudience !== (base.audience ?? null));

  const secretChanged =
    clearSecretConfig ||
    resetDcrClient ||
    Boolean(input?.clearClientSecret) ||
    (input?.clientSecret !== undefined &&
      input.clientSecret !== null &&
      input.clientSecret.length > 0);

  const nextSecrets: EncryptedProviderAuthPayload = {
    oauthClientSecret:
      clearSecretConfig || input?.clearClientSecret || resetDcrClient
        ? undefined
        : input?.clientSecret !== undefined && input.clientSecret !== null
          ? input.clientSecret || undefined
          : existingSecrets.oauthClientSecret,
    oauthAccessToken:
      clearSecretConfig || clientChanged || secretChanged
        ? undefined
        : existingSecrets.oauthAccessToken,
    oauthRefreshToken:
      clearSecretConfig || clientChanged
        ? undefined
        : existingSecrets.oauthRefreshToken,
  };

  const tokensCleared = Boolean(
    clearSecretConfig ||
      clientChanged ||
      (secretChanged && existingSecrets.oauthAccessToken),
  );

  const finalClientId = resetDcrClient
    ? null
    : nextClientId !== undefined
      ? nextClientId
      : (base.clientId ?? null);

  const resolveEndpointOnSave = (
    nextVal: string | null | undefined,
    prevVal: string | null | undefined,
  ): string | null => {
    const prev = prevVal ?? null;
    if (urlChanged) {
      return nextVal !== undefined && nextVal !== prev ? nextVal : null;
    }
    return nextVal !== undefined ? nextVal : prev;
  };

  let nextStatus = base.status;
  if (tokensCleared || !nextSecrets.oauthAccessToken) {
    if (authType === UpstreamAuthType.OAUTH2_AUTH_CODE) {
      nextStatus = UpstreamOAuthStatus.PENDING_AUTHORIZATION;
    } else {
      nextStatus = finalClientId
        ? UpstreamOAuthStatus.PENDING_AUTHORIZATION
        : UpstreamOAuthStatus.NOT_CONFIGURED;
    }
  }

  const nextMeta: StoredUpstreamOAuthMeta = {
    status: nextStatus,
    issuerUrl: resolveEndpointOnSave(nextIssuer, base.issuerUrl),
    authorizationUrl: resolveEndpointOnSave(nextAuthUrl, base.authorizationUrl),
    tokenUrl: resolveEndpointOnSave(nextTokenUrl, base.tokenUrl),
    registrationUrl: resolveEndpointOnSave(nextRegUrl, base.registrationUrl),
    clientId: finalClientId,
    scopes: nextScopes !== undefined ? nextScopes : (base.scopes ?? null),
    audience:
      nextAudience !== undefined ? nextAudience : (base.audience ?? null),
    tokenEndpointAuthMethod: clientChanged
      ? null
      : (base.tokenEndpointAuthMethod ?? null),
    tokenExpiresAt: tokensCleared ? null : (base.tokenExpiresAt ?? null),
    connectedAt: tokensCleared ? null : (base.connectedAt ?? null),
    lastError: tokensCleared ? null : (base.lastError ?? null),
    dynamicClientRegistered:
      resetDcrClient || clientIdExplicitlyChanged
        ? false
        : Boolean(base.dynamicClientRegistered),
  };

  return {
    metaJson: JSON.stringify(nextMeta),
    secrets: nextSecrets,
    tokensCleared,
  };
}

async function oauthFetch(
  rawUrl: string,
  allowPrivateNetwork: boolean,
  init: RequestInit,
  timeoutMs = OAUTH_FETCH_TIMEOUT_MS,
): Promise<Response> {
  const safeUrl = await assertSafeOAuthEndpointUrl(
    rawUrl,
    allowPrivateNetwork,
    true,
  );
  const signal = init.signal
    ? AbortSignal.any([init.signal, AbortSignal.timeout(timeoutMs)])
    : AbortSignal.timeout(timeoutMs);

  if (!allowPrivateNetwork) {
    return ssrfSafeFetch(safeUrl.toString(), {
      ...init,
      redirect: "error",
      signal,
    });
  }

  return fetch(safeUrl.toString(), {
    ...init,
    redirect: "error",
    signal,
  });
}

async function readBoundedJson(
  res: Response,
): Promise<Record<string, unknown> | null> {
  const contentLength = Number(res.headers.get("content-length") ?? "0");
  if (contentLength > MAX_OAUTH_RESPONSE_BYTES) {
    throw new AppError(
      "Upstream OAuth response exceeded maximum allowed size",
      502,
      "UPSTREAM_OAUTH_ERROR",
    );
  }
  const text = await res.text();
  if (Buffer.byteLength(text, "utf8") > MAX_OAUTH_RESPONSE_BYTES) {
    throw new AppError(
      "Upstream OAuth response exceeded maximum allowed size",
      502,
      "UPSTREAM_OAUTH_ERROR",
    );
  }
  if (!text.trim()) return null;
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function parseWwwAuthenticateParams(
  header: string | null,
): Record<string, string> {
  if (!header) return {};
  const params: Record<string, string> = {};
  const re = /([a-zA-Z0-9_-]+)="([^"]*)"/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(header)) !== null) {
    params[match[1]!.toLowerCase()] = match[2]!;
  }
  return params;
}

interface DiscoveredOAuthServer {
  issuerUrl: string | null;
  authorizationUrl: string | null;
  tokenUrl: string | null;
  registrationUrl: string | null;
  scopes: string | null;
  tokenEndpointAuthMethodsSupported: string[];
}

function buildAuthServerMetadataCandidates(issuerUrl: string): string[] {
  const parsed = new URL(issuerUrl);
  const pathSuffix =
    parsed.pathname && parsed.pathname !== "/"
      ? parsed.pathname.replace(/\/+$/, "")
      : "";
  const candidates: string[] = [];
  if (pathSuffix) {
    candidates.push(
      `${parsed.origin}/.well-known/oauth-authorization-server${pathSuffix}`,
    );
    candidates.push(
      `${parsed.origin}/.well-known/openid-configuration${pathSuffix}`,
    );
    candidates.push(
      `${parsed.origin}${pathSuffix}/.well-known/openid-configuration`,
    );
  } else {
    candidates.push(`${parsed.origin}/.well-known/oauth-authorization-server`);
    candidates.push(`${parsed.origin}/.well-known/openid-configuration`);
  }
  return candidates;
}

function chooseTokenEndpointAuthMethod(
  supported: string[],
  hasClientSecret: boolean,
  preferred?: OAuthTokenEndpointAuthMethod | null,
): OAuthTokenEndpointAuthMethod {
  if (preferred) {
    if (!hasClientSecret && preferred !== "none") {
      return "none";
    }
    return preferred;
  }
  if (!hasClientSecret) {
    return "none";
  }
  if (supported.length > 0) {
    if (supported.includes("client_secret_basic")) {
      return "client_secret_basic";
    }
    if (supported.includes("client_secret_post")) {
      return "client_secret_post";
    }
  }
  return "client_secret_basic";
}

function applyClientAuthToTokenRequest(
  headers: Record<string, string>,
  body: URLSearchParams,
  clientId: string,
  clientSecret: string | undefined,
  authMethod: OAuthTokenEndpointAuthMethod,
): void {
  if (clientSecret && authMethod === "client_secret_basic") {
    const encoded = Buffer.from(
      `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
      "utf8",
    ).toString("base64");
    headers.Authorization = `Basic ${encoded}`;
  } else if (clientSecret && authMethod === "client_secret_post") {
    body.set("client_id", clientId);
    body.set("client_secret", clientSecret);
  } else {
    body.set("client_id", clientId);
  }
}

export async function discoverUpstreamOAuthMetadata(params: {
  providerUrl: string;
  allowPrivateNetwork: boolean;
  manualIssuerUrl?: string | null;
  manualAuthorizationUrl?: string | null;
  manualTokenUrl?: string | null;
  manualRegistrationUrl?: string | null;
  manualScopes?: string | null;
}): Promise<DiscoveredOAuthServer> {
  const { providerUrl, allowPrivateNetwork } = params;
  const parsedProvider = await assertSafeOAuthEndpointUrl(
    providerUrl,
    allowPrivateNetwork,
    true,
  );

  let issuerCandidate = params.manualIssuerUrl?.trim() || null;
  let discoveredScope: string | null = null;

  // Step 1: RFC 9728 Protected Resource Metadata discovery if issuer is not manually set
  if (!issuerCandidate) {
    const prmCandidates: string[] = [];

    // Probe upstream endpoint for 401 WWW-Authenticate resource_metadata hint
    try {
      const probeRes = await oauthFetch(
        providerUrl,
        allowPrivateNetwork,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: {
              protocolVersion: "2025-03-26",
              capabilities: {},
              clientInfo: {
                name: "privatemcp-oauth-discovery",
                version: CONFIG.APP_VERSION,
              },
            },
          }),
        },
        8_000,
      );
      if (probeRes.status === 401) {
        const wwwAuth = parseWwwAuthenticateParams(
          probeRes.headers.get("www-authenticate"),
        );
        if (wwwAuth.resource_metadata) {
          // Validate resource_metadata URL against SSRF & HTTPS rules before queuing it
          await assertSafeOAuthEndpointUrl(
            wwwAuth.resource_metadata,
            allowPrivateNetwork,
            true,
          );
          prmCandidates.push(wwwAuth.resource_metadata);
        }
        if (wwwAuth.scope) {
          discoveredScope = wwwAuth.scope;
        }
      }
      // Consume/cancel body to release socket
      await probeRes.body?.cancel().catch(() => {});
    } catch (err) {
      if (
        err instanceof AppError &&
        (err.code === "SSRF_BLOCKED" || err.code === "INVALID_UPSTREAM_URL")
      ) {
        throw err;
      }
      // Fall back to well-known paths below
    }

    const pathSuffix =
      parsedProvider.pathname && parsedProvider.pathname !== "/"
        ? parsedProvider.pathname.replace(/\/+$/, "")
        : "";
    if (pathSuffix) {
      prmCandidates.push(
        `${parsedProvider.origin}/.well-known/oauth-protected-resource${pathSuffix}`,
      );
    }
    prmCandidates.push(
      `${parsedProvider.origin}/.well-known/oauth-protected-resource`,
    );

    const seen = new Set<string>();
    for (const prmUrl of prmCandidates) {
      if (seen.has(prmUrl)) continue;
      seen.add(prmUrl);
      try {
        const res = await oauthFetch(
          prmUrl,
          allowPrivateNetwork,
          { method: "GET", headers: { Accept: "application/json" } },
          8_000,
        );
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          continue;
        }
        const doc = await readBoundedJson(res);
        if (!doc) continue;
        if (
          Array.isArray(doc.authorization_servers) &&
          typeof doc.authorization_servers[0] === "string"
        ) {
          const authSrv = doc.authorization_servers[0].trim();
          await assertSafeOAuthEndpointUrl(authSrv, allowPrivateNetwork, true);
          issuerCandidate = authSrv;
        }
        if (
          !discoveredScope &&
          Array.isArray(doc.scopes_supported) &&
          doc.scopes_supported.length > 0
        ) {
          discoveredScope = doc.scopes_supported
            .filter((s): s is string => typeof s === "string")
            .join(" ");
        }
        if (issuerCandidate) break;
      } catch (err) {
        if (
          err instanceof AppError &&
          (err.code === "SSRF_BLOCKED" || err.code === "INVALID_UPSTREAM_URL")
        ) {
          throw err;
        }
      }
    }

    // Legacy fallback: authorization server metadata at the resource origin
    if (!issuerCandidate) {
      issuerCandidate = parsedProvider.origin;
    }
  } else {
    await assertSafeOAuthEndpointUrl(issuerCandidate, allowPrivateNetwork, true);
  }

  // Step 2: RFC 8414 Authorization Server Metadata (with OIDC discovery fallback)
  let discoveredAuthUrl: string | null = null;
  let discoveredTokenUrl: string | null = null;
  let discoveredRegUrl: string | null = null;
  let discoveredIssuer: string | null = issuerCandidate;
  let authMethodsSupported: string[] = [];

  for (const metaUrl of buildAuthServerMetadataCandidates(issuerCandidate)) {
    try {
      const res = await oauthFetch(
        metaUrl,
        allowPrivateNetwork,
        { method: "GET", headers: { Accept: "application/json" } },
        8_000,
      );
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        continue;
      }
      const doc = await readBoundedJson(res);
      if (!doc) continue;

      if (typeof doc.issuer === "string" && doc.issuer.trim()) {
        discoveredIssuer = doc.issuer.trim();
      }
      if (
        typeof doc.authorization_endpoint === "string" &&
        doc.authorization_endpoint.trim()
      ) {
        await assertSafeOAuthEndpointUrl(
          doc.authorization_endpoint.trim(),
          allowPrivateNetwork,
          false,
        );
        discoveredAuthUrl = doc.authorization_endpoint.trim();
      }
      if (
        typeof doc.token_endpoint === "string" &&
        doc.token_endpoint.trim()
      ) {
        await assertSafeOAuthEndpointUrl(
          doc.token_endpoint.trim(),
          allowPrivateNetwork,
          true,
        );
        discoveredTokenUrl = doc.token_endpoint.trim();
      }
      if (
        typeof doc.registration_endpoint === "string" &&
        doc.registration_endpoint.trim()
      ) {
        await assertSafeOAuthEndpointUrl(
          doc.registration_endpoint.trim(),
          allowPrivateNetwork,
          true,
        );
        discoveredRegUrl = doc.registration_endpoint.trim();
      }
      if (Array.isArray(doc.token_endpoint_auth_methods_supported)) {
        authMethodsSupported = doc.token_endpoint_auth_methods_supported.filter(
          (m): m is string => typeof m === "string",
        );
      }
      if (
        !discoveredScope &&
        Array.isArray(doc.scopes_supported) &&
        doc.scopes_supported.length > 0
      ) {
        discoveredScope = doc.scopes_supported
          .filter((s): s is string => typeof s === "string")
          .join(" ");
      }
      if (discoveredTokenUrl || discoveredAuthUrl) break;
    } catch (err) {
      if (
        err instanceof AppError &&
        (err.code === "SSRF_BLOCKED" || err.code === "INVALID_UPSTREAM_URL")
      ) {
        throw err;
      }
    }
  }

  const finalAuthUrl =
    params.manualAuthorizationUrl?.trim() || discoveredAuthUrl;
  const finalTokenUrl = params.manualTokenUrl?.trim() || discoveredTokenUrl;
  const finalRegUrl =
    params.manualRegistrationUrl?.trim() || discoveredRegUrl;

  if (finalAuthUrl) {
    await assertSafeOAuthEndpointUrl(finalAuthUrl, allowPrivateNetwork, false);
  }
  if (finalTokenUrl) {
    await assertSafeOAuthEndpointUrl(finalTokenUrl, allowPrivateNetwork, true);
  }
  if (finalRegUrl) {
    await assertSafeOAuthEndpointUrl(finalRegUrl, allowPrivateNetwork, true);
  }

  return {
    issuerUrl: params.manualIssuerUrl?.trim() || discoveredIssuer,
    authorizationUrl: finalAuthUrl,
    tokenUrl: finalTokenUrl,
    registrationUrl: finalRegUrl,
    scopes: params.manualScopes?.trim() || discoveredScope,
    tokenEndpointAuthMethodsSupported: authMethodsSupported,
  };
}

interface ParsedTokenResponse {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number | null;
  scope?: string;
}

async function parseTokenResponse(
  res: Response,
): Promise<{
  ok: true;
  token: ParsedTokenResponse;
} | {
  ok: false;
  errorCode: string;
  errorDescription: string;
  isInvalidGrant: boolean;
}> {
  const doc = await readBoundedJson(res);
  if (!res.ok) {
    const errorCode =
      typeof doc?.error === "string" ? doc.error : `http_${res.status}`;
    const errorDescription =
      typeof doc?.error_description === "string"
        ? doc.error_description
        : `Upstream token endpoint returned HTTP ${res.status}`;
    const isInvalidGrant =
      res.status === 401 ||
      errorCode === "invalid_grant" ||
      errorCode === "invalid_token" ||
      errorCode === "unauthorized_client" ||
      errorCode === "invalid_client";
    return { ok: false, errorCode, errorDescription, isInvalidGrant };
  }

  const accessToken =
    typeof doc?.access_token === "string" ? doc.access_token.trim() : "";
  if (!accessToken) {
    return {
      ok: false,
      errorCode: "invalid_response",
      errorDescription: "Upstream token endpoint did not return an access_token",
      isInvalidGrant: false,
    };
  }

  const refreshToken =
    typeof doc?.refresh_token === "string" && doc.refresh_token.trim()
      ? doc.refresh_token.trim()
      : undefined;

  const expiresIn =
    typeof doc?.expires_in === "number" && Number.isFinite(doc.expires_in)
      ? doc.expires_in
      : typeof doc?.expires_in === "string" &&
          Number.isFinite(Number(doc.expires_in))
        ? Number(doc.expires_in)
        : null;

  const expiresAt =
    expiresIn !== null && expiresIn > 0
      ? Date.now() + Math.floor(expiresIn * 1000)
      : null;

  const scope =
    typeof doc?.scope === "string" && doc.scope.trim()
      ? doc.scope.trim()
      : undefined;

  return {
    ok: true,
    token: { accessToken, refreshToken, expiresAt, scope },
  };
}

export class UpstreamOAuthService {
  private static readonly refreshLocks = new Map<string, Promise<string>>();

  static pruneExpiredStates(): number {
    const now = Date.now();
    const res = db
      .delete(upstreamOAuthStates)
      .where(lt(upstreamOAuthStates.expiresAt, now))
      .run();
    return res.changes;
  }

  private static getProviderOrThrow(providerId: string): ProviderRow {
    const row = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, providerId))
      .get();
    if (!row) {
      throw new NotFoundError(`Upstream provider '${providerId}' not found`);
    }
    if (row.transport === UpstreamTransport.STDIO || !row.url) {
      throw new AppError(
        `Provider '${row.name}' is not a remote HTTP/SSE MCP provider`,
        400,
        "INVALID_OAUTH_PROVIDER",
      );
    }
    return row;
  }

  static markAuthFailure(
    providerId: string,
    status: UpstreamOAuthStatus.EXPIRED | UpstreamOAuthStatus.ERROR,
    message: string,
    actor?: UserProfile,
    clearTokens = false,
  ): void {
    const row = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, providerId))
      .get();
    if (!row || !isOAuthUpstreamAuthType(row.authType)) return;

    const meta = parseStoredOAuthMeta(row.oauthMetaJson);
    const secrets = decryptProviderAuthPayload(row.encryptedAuthJson);
    const nextMeta: StoredUpstreamOAuthMeta = {
      ...meta,
      status,
      lastError: message.slice(0, 500),
      ...(clearTokens ? { tokenExpiresAt: null } : {}),
    };
    const nextSecrets: EncryptedProviderAuthPayload = clearTokens
      ? {
          ...secrets,
          oauthAccessToken: undefined,
          oauthRefreshToken: undefined,
        }
      : {
          ...secrets,
          oauthAccessToken:
            status === UpstreamOAuthStatus.EXPIRED
              ? undefined
              : secrets.oauthAccessToken,
        };

    const now = Date.now();
    db.transaction((tx) => {
      tx.update(mcpProviders)
        .set({
          oauthMetaJson: JSON.stringify(nextMeta),
          encryptedAuthJson: encryptProviderAuthPayload(nextSecrets),
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, providerId))
        .run();
    });

    const failAction =
      status === UpstreamOAuthStatus.EXPIRED
        ? "provider.oauth.expired"
        : "provider.oauth.error";

    AuditService.record({
      category: AuditCategory.AUTH_ACCESS,
      action: failAction,
      authType: actor ? AuditAuthType.SESSION : AuditAuthType.ANONYMOUS,
      userId: actor?.id ?? null,
      userName: actor?.name ?? null,
      clientId: "privatemcp-gateway",
      clientName: "PrivateMCP Upstream OAuth",
      providerId: row.slug,
      targetType: "provider",
      targetId: row.id,
      toolName: failAction,
      status: AuditStatus.ERROR,
      errorMessage: message.slice(0, 500),
      args: {
        authType: row.authType,
        oauthStatus: status,
      },
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: row.id,
      slug: row.slug,
      action: "oauth_updated",
      oauthStatus: status,
    });
  }

  static async startAuthorization(
    providerId: string,
    actor: UserProfile,
  ): Promise<UpstreamOAuthAuthorizeResponse> {
    const row = this.getProviderOrThrow(providerId);
    if (row.authType !== UpstreamAuthType.OAUTH2_AUTH_CODE) {
      throw new AppError(
        `Provider '${row.name}' is not configured for OAuth 2.1 authorization code flow`,
        400,
        "INVALID_OAUTH_PROVIDER",
      );
    }

    const meta = parseStoredOAuthMeta(row.oauthMetaJson);
    const secrets = decryptProviderAuthPayload(row.encryptedAuthJson);
    const needDiscovery =
      !meta.authorizationUrl || !meta.tokenUrl || !meta.clientId;

    let issuerUrl = meta.issuerUrl ?? null;
    let authorizationUrl = meta.authorizationUrl ?? null;
    let tokenUrl = meta.tokenUrl ?? null;
    let registrationUrl = meta.registrationUrl ?? null;
    let scopes = meta.scopes ?? null;
    let supportedAuthMethods: string[] = [];

    if (needDiscovery) {
      const discovered = await discoverUpstreamOAuthMetadata({
        providerUrl: row.url!,
        allowPrivateNetwork: row.allowPrivateNetwork,
        manualIssuerUrl: meta.issuerUrl,
        manualAuthorizationUrl: meta.authorizationUrl,
        manualTokenUrl: meta.tokenUrl,
        manualRegistrationUrl: meta.registrationUrl,
        manualScopes: meta.scopes,
      });
      issuerUrl = discovered.issuerUrl;
      authorizationUrl = discovered.authorizationUrl;
      tokenUrl = discovered.tokenUrl;
      registrationUrl = discovered.registrationUrl;
      scopes = discovered.scopes;
      supportedAuthMethods = discovered.tokenEndpointAuthMethodsSupported;
    } else {
      if (authorizationUrl) {
        await assertSafeOAuthEndpointUrl(
          authorizationUrl,
          row.allowPrivateNetwork,
          false,
        );
      }
      if (tokenUrl) {
        await assertSafeOAuthEndpointUrl(
          tokenUrl,
          row.allowPrivateNetwork,
          true,
        );
      }
    }

    if (!authorizationUrl || !tokenUrl) {
      throw new AppError(
        "Could not discover upstream OAuth authorization/token endpoints; configure them manually in provider settings",
        400,
        "UPSTREAM_OAUTH_DISCOVERY_FAILED",
      );
    }

    const redirectUri = buildOAuthCallbackUrl();
    let clientId = meta.clientId ?? null;
    let clientSecret = secrets.oauthClientSecret;
    let dynamicClientRegistered = Boolean(meta.dynamicClientRegistered);
    let tokenEndpointAuthMethod: OAuthTokenEndpointAuthMethod =
      chooseTokenEndpointAuthMethod(
        supportedAuthMethods,
        Boolean(clientSecret),
        meta.tokenEndpointAuthMethod,
      );

    // Optional RFC 7591 Dynamic Client Registration when clientId is not set
    if (!clientId) {
      if (!registrationUrl) {
        throw new AppError(
          "Upstream OAuth server does not advertise a registration_endpoint; configure Client ID manually",
          400,
          "OAUTH_CLIENT_ID_REQUIRED",
        );
      }
      const preferredDcrMethod: OAuthTokenEndpointAuthMethod =
        supportedAuthMethods.length === 0 ||
        supportedAuthMethods.includes("none")
          ? "none"
          : supportedAuthMethods.includes("client_secret_basic")
            ? "client_secret_basic"
            : "client_secret_post";

      const dcrRes = await oauthFetch(
        registrationUrl,
        row.allowPrivateNetwork,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({
            client_name: "PrivateMCP Gateway",
            redirect_uris: [redirectUri],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: preferredDcrMethod,
          }),
        },
      );

      const dcrDoc = await readBoundedJson(dcrRes);
      if (!dcrRes.ok || !dcrDoc || typeof dcrDoc.client_id !== "string") {
        const msg =
          typeof dcrDoc?.error_description === "string"
            ? dcrDoc.error_description
            : `Dynamic client registration failed (HTTP ${dcrRes.status})`;
        throw new AppError(msg, 502, "UPSTREAM_OAUTH_DCR_FAILED");
      }

      clientId = dcrDoc.client_id.trim();
      clientSecret =
        typeof dcrDoc.client_secret === "string" && dcrDoc.client_secret.trim()
          ? dcrDoc.client_secret.trim()
          : undefined;
      dynamicClientRegistered = true;

      const returnedMethod =
        typeof dcrDoc.token_endpoint_auth_method === "string"
          ? dcrDoc.token_endpoint_auth_method
          : null;
      if (
        returnedMethod === "none" ||
        returnedMethod === "client_secret_basic" ||
        returnedMethod === "client_secret_post"
      ) {
        tokenEndpointAuthMethod = returnedMethod;
      } else {
        tokenEndpointAuthMethod = clientSecret ? "client_secret_basic" : "none";
      }
    }

    const now = Date.now();
    const expiresAt = now + OAUTH_STATE_TTL_MS;
    const rawState = randomToken(32);
    const stateHash = sha256Hex(rawState);
    const codeVerifier = randomToken(48);
    const codeChallenge = sha256Base64Url(codeVerifier);
    const resource = canonicalResourceUri(row.url!);

    const nextMeta: StoredUpstreamOAuthMeta = {
      ...meta,
      status:
        meta.status === UpstreamOAuthStatus.CONNECTED
          ? UpstreamOAuthStatus.CONNECTED
          : UpstreamOAuthStatus.PENDING_AUTHORIZATION,
      issuerUrl,
      authorizationUrl,
      tokenUrl,
      registrationUrl,
      clientId,
      scopes,
      tokenEndpointAuthMethod,
      dynamicClientRegistered,
      lastError: null,
    };
    const nextSecrets: EncryptedProviderAuthPayload = {
      ...secrets,
      oauthClientSecret: clientSecret,
    };

    db.transaction((tx) => {
      tx.update(mcpProviders)
        .set({
          oauthMetaJson: JSON.stringify(nextMeta),
          encryptedAuthJson: encryptProviderAuthPayload(nextSecrets),
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, row.id))
        .run();

      tx.insert(upstreamOAuthStates)
        .values({
          stateHash,
          providerId: row.id,
          userId: actor.id,
          userName: actor.name,
          encryptedCodeVerifier: encryptSecret(codeVerifier),
          redirectUri,
          resource,
          tokenUrl,
          clientId,
          encryptedClientSecret: clientSecret
            ? encryptSecret(clientSecret)
            : null,
          tokenEndpointAuthMethod,
          scopes,
          expiresAt,
          usedAt: null,
          createdAt: now,
        })
        .run();
    });

    const authRedirect = new URL(authorizationUrl);
    authRedirect.searchParams.set("response_type", "code");
    authRedirect.searchParams.set("client_id", clientId);
    authRedirect.searchParams.set("redirect_uri", redirectUri);
    authRedirect.searchParams.set("code_challenge", codeChallenge);
    authRedirect.searchParams.set("code_challenge_method", "S256");
    authRedirect.searchParams.set("state", rawState);
    authRedirect.searchParams.set("resource", resource);
    if (scopes) {
      authRedirect.searchParams.set("scope", scopes);
    }
    if (meta.audience) {
      authRedirect.searchParams.set("audience", meta.audience);
    }

    AuditService.recordAdminMutation({
      actor,
      action: "provider.oauth.authorize_started",
      targetType: "provider",
      targetId: row.id,
      providerId: row.slug,
      details: {
        issuerUrl,
        authorizationUrl,
        tokenUrl,
        clientId,
        dynamicClientRegistered,
        scopes,
      },
    });

    return {
      authorizeUrl: authRedirect.toString(),
      expiresAt,
      dynamicClientRegistered,
    };
  }

  static async handleCallback(params: {
    state?: string;
    code?: string;
    error?: string;
    errorDescription?: string;
  }): Promise<{ redirectTo: string }> {
    const publicBase = CONFIG.PUBLIC_URL.replace(/\/+$/, "");

    if (!params.state || !params.state.trim()) {
      return {
        redirectTo: `${publicBase}/providers?oauth=error&oauth_error=missing_state`,
      };
    }

    const stateHash = sha256Hex(params.state.trim());
    const now = Date.now();

    // Atomically consume single-use state token
    const stateRow = db.transaction((tx) => {
      const existing = tx
        .select()
        .from(upstreamOAuthStates)
        .where(
          and(
            eq(upstreamOAuthStates.stateHash, stateHash),
            isNull(upstreamOAuthStates.usedAt),
            gt(upstreamOAuthStates.expiresAt, now),
          ),
        )
        .get();
      if (!existing) return null;

      const updated = tx
        .update(upstreamOAuthStates)
        .set({ usedAt: now })
        .where(
          and(
            eq(upstreamOAuthStates.stateHash, stateHash),
            isNull(upstreamOAuthStates.usedAt),
          ),
        )
        .run();

      return updated.changes === 1 ? existing : null;
    });

    if (!stateRow) {
      return {
        redirectTo: `${publicBase}/providers?oauth=error&oauth_error=invalid_state`,
      };
    }

    const provider = db
      .select()
      .from(mcpProviders)
      .where(eq(mcpProviders.id, stateRow.providerId))
      .get();

    if (!provider || provider.authType !== UpstreamAuthType.OAUTH2_AUTH_CODE) {
      return {
        redirectTo: `${publicBase}/providers?oauth=error&oauth_error=provider_not_found`,
      };
    }

    const providerPageUrl = `${publicBase}/providers/${encodeURIComponent(provider.id)}`;

    if (params.error) {
      const errMsg = params.errorDescription
        ? `${params.error}: ${params.errorDescription}`
        : params.error;
      this.markAuthFailure(
        provider.id,
        UpstreamOAuthStatus.ERROR,
        `Upstream authorization failed (${errMsg})`,
      );
      return {
        redirectTo: `${providerPageUrl}?oauth=error&oauth_error=upstream_denied`,
      };
    }

    if (!params.code || !params.code.trim()) {
      this.markAuthFailure(
        provider.id,
        UpstreamOAuthStatus.ERROR,
        "Upstream OAuth callback missing authorization code",
      );
      return {
        redirectTo: `${providerPageUrl}?oauth=error&oauth_error=missing_code`,
      };
    }

    try {
      const codeVerifier = decryptSecret(stateRow.encryptedCodeVerifier);
      const clientSecret = stateRow.encryptedClientSecret
        ? decryptSecret(stateRow.encryptedClientSecret)
        : undefined;
      const authMethod = (stateRow.tokenEndpointAuthMethod ||
        "none") as OAuthTokenEndpointAuthMethod;

      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      };
      const body = new URLSearchParams({
        grant_type: "authorization_code",
        code: params.code.trim(),
        redirect_uri: stateRow.redirectUri,
        code_verifier: codeVerifier,
        resource: stateRow.resource,
      });
      applyClientAuthToTokenRequest(
        headers,
        body,
        stateRow.clientId,
        clientSecret,
        authMethod,
      );

      const tokenRes = await oauthFetch(
        stateRow.tokenUrl,
        provider.allowPrivateNetwork,
        {
          method: "POST",
          headers,
          body: body.toString(),
        },
      );
      const parsed = await parseTokenResponse(tokenRes);
      if (!parsed.ok) {
        this.markAuthFailure(
          provider.id,
          UpstreamOAuthStatus.ERROR,
          `Token exchange failed (${parsed.errorCode}): ${parsed.errorDescription}`,
        );
        return {
          redirectTo: `${providerPageUrl}?oauth=error&oauth_error=token_exchange_failed`,
        };
      }

      const currentMeta = parseStoredOAuthMeta(provider.oauthMetaJson);
      const currentSecrets = decryptProviderAuthPayload(
        provider.encryptedAuthJson,
      );
      const completedAt = Date.now();

      const nextMeta: StoredUpstreamOAuthMeta = {
        ...currentMeta,
        status: UpstreamOAuthStatus.CONNECTED,
        clientId: stateRow.clientId,
        tokenUrl: stateRow.tokenUrl,
        tokenEndpointAuthMethod: authMethod,
        scopes: parsed.token.scope ?? currentMeta.scopes ?? stateRow.scopes,
        tokenExpiresAt: parsed.token.expiresAt,
        connectedAt: completedAt,
        lastError: null,
      };
      const nextSecrets: EncryptedProviderAuthPayload = {
        ...currentSecrets,
        oauthClientSecret: clientSecret ?? currentSecrets.oauthClientSecret,
        oauthAccessToken: parsed.token.accessToken,
        oauthRefreshToken: parsed.token.refreshToken,
      };

      db.transaction((tx) => {
        tx.update(mcpProviders)
          .set({
            oauthMetaJson: JSON.stringify(nextMeta),
            encryptedAuthJson: encryptProviderAuthPayload(nextSecrets),
            updatedAt: completedAt,
          })
          .where(eq(mcpProviders.id, provider.id))
          .run();
      });

      await upstreamHttpPool.evict(provider.id);

      AuditService.record({
        category: AuditCategory.AUTH_ACCESS,
        action: "provider.oauth.connected",
        authType: AuditAuthType.SESSION,
        userId: stateRow.userId,
        userName: stateRow.userName,
        clientId: "dashboard",
        clientName: "Web Dashboard",
        providerId: provider.slug,
        targetType: "provider",
        targetId: provider.id,
        toolName: "provider.oauth.connected",
        status: AuditStatus.SUCCESS,
        args: {
          authType: provider.authType,
          clientId: stateRow.clientId,
          hasRefreshToken: Boolean(nextSecrets.oauthRefreshToken),
          tokenExpiresAt: parsed.token.expiresAt,
          scopes: nextMeta.scopes,
        },
      });

      sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
        id: provider.id,
        slug: provider.slug,
        action: "oauth_connected",
        oauthStatus: UpstreamOAuthStatus.CONNECTED,
      });

      return {
        redirectTo: `${providerPageUrl}?oauth=connected`,
      };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      log.warn({ providerId: provider.id, err: msg }, "Upstream OAuth callback failed");
      this.markAuthFailure(
        provider.id,
        UpstreamOAuthStatus.ERROR,
        `Upstream OAuth callback failed: ${msg}`,
      );
      return {
        redirectTo: `${providerPageUrl}?oauth=error&oauth_error=callback_failed`,
      };
    }
  }

  static async getAccessToken(
    providerId: string,
    opts?: { forceRefresh?: boolean; failedAccessToken?: string },
  ): Promise<string> {
    const forceRefresh = Boolean(opts?.forceRefresh);

    // Fast path when token is valid and not within refresh skew window
    if (!forceRefresh) {
      const row = this.getProviderOrThrow(providerId);
      const meta = parseStoredOAuthMeta(row.oauthMetaJson);
      const secrets = decryptProviderAuthPayload(row.encryptedAuthJson);
      if (
        secrets.oauthAccessToken &&
        meta.status === UpstreamOAuthStatus.CONNECTED &&
        (!meta.tokenExpiresAt ||
          meta.tokenExpiresAt - Date.now() > TOKEN_REFRESH_SKEW_MS)
      ) {
        return secrets.oauthAccessToken;
      }
    }

    // Single-flight refresh lock per providerId prevents parallel refresh races
    const existing = this.refreshLocks.get(providerId);
    if (existing) {
      const candidate = await existing;
      if (
        !forceRefresh ||
        !opts?.failedAccessToken ||
        candidate !== opts.failedAccessToken
      ) {
        return candidate;
      }
    }

    const activeAfterWait = this.refreshLocks.get(providerId);
    if (activeAfterWait) {
      return activeAfterWait;
    }

    const refreshPromise = this.performTokenAcquisition(
      providerId,
      forceRefresh,
      opts?.failedAccessToken,
    );
    this.refreshLocks.set(providerId, refreshPromise);
    try {
      return await refreshPromise;
    } finally {
      if (this.refreshLocks.get(providerId) === refreshPromise) {
        this.refreshLocks.delete(providerId);
      }
    }
  }

  private static async performTokenAcquisition(
    providerId: string,
    forceRefresh: boolean,
    failedAccessToken?: string,
  ): Promise<string> {
    const row = this.getProviderOrThrow(providerId);
    if (!isOAuthUpstreamAuthType(row.authType)) {
      throw new AppError(
        `Provider '${row.name}' does not use OAuth 2.1 authentication`,
        400,
        "INVALID_OAUTH_PROVIDER",
      );
    }

    const meta = parseStoredOAuthMeta(row.oauthMetaJson);
    const secrets = decryptProviderAuthPayload(row.encryptedAuthJson);

    // Re-check fresh DB state inside the lock:
    // - If non-force and another caller just refreshed, reuse it.
    // - If forceRefresh after 401 and another caller ALREADY rotated away from
    //   failedAccessToken, reuse the newly stored token without double-refreshing.
    if (
      secrets.oauthAccessToken &&
      meta.status === UpstreamOAuthStatus.CONNECTED &&
      (!meta.tokenExpiresAt ||
        meta.tokenExpiresAt - Date.now() > TOKEN_REFRESH_SKEW_MS)
    ) {
      if (!forceRefresh) {
        return secrets.oauthAccessToken;
      }
      if (failedAccessToken && secrets.oauthAccessToken !== failedAccessToken) {
        return secrets.oauthAccessToken;
      }
    }

    const resource = canonicalResourceUri(row.url!);

    if (row.authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS) {
      if (!meta.clientId) {
        this.markAuthFailure(
          row.id,
          UpstreamOAuthStatus.ERROR,
          "OAuth 2.1 client credentials provider is missing Client ID",
        );
        throw new AppError(
          `Provider '${row.name}' is missing OAuth Client ID`,
          400,
          "UPSTREAM_OAUTH_CONFIG_ERROR",
        );
      }

      let tokenUrl = meta.tokenUrl ?? null;
      let issuerUrl = meta.issuerUrl ?? null;
      let scopes = meta.scopes ?? null;
      let supportedAuthMethods: string[] = [];

      if (!tokenUrl) {
        const discovered = await discoverUpstreamOAuthMetadata({
          providerUrl: row.url!,
          allowPrivateNetwork: row.allowPrivateNetwork,
          manualIssuerUrl: meta.issuerUrl,
          manualTokenUrl: meta.tokenUrl,
          manualScopes: meta.scopes,
        });
        tokenUrl = discovered.tokenUrl;
        issuerUrl = discovered.issuerUrl;
        scopes = discovered.scopes;
        supportedAuthMethods = discovered.tokenEndpointAuthMethodsSupported;
      }

      if (!tokenUrl) {
        const msg =
          "Could not discover upstream OAuth token endpoint; configure Token URL manually";
        this.markAuthFailure(row.id, UpstreamOAuthStatus.ERROR, msg);
        throw new AppError(msg, 400, "UPSTREAM_OAUTH_DISCOVERY_FAILED");
      }

      const authMethod = chooseTokenEndpointAuthMethod(
        supportedAuthMethods,
        Boolean(secrets.oauthClientSecret),
        meta.tokenEndpointAuthMethod,
      );

      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      };
      const body = new URLSearchParams({
        grant_type: "client_credentials",
        resource,
      });
      if (scopes) body.set("scope", scopes);
      if (meta.audience) body.set("audience", meta.audience);
      applyClientAuthToTokenRequest(
        headers,
        body,
        meta.clientId,
        secrets.oauthClientSecret,
        authMethod,
      );

      let tokenRes: Response;
      try {
        tokenRes = await oauthFetch(tokenUrl, row.allowPrivateNetwork, {
          method: "POST",
          headers,
          body: body.toString(),
        });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        this.markAuthFailure(
          row.id,
          UpstreamOAuthStatus.ERROR,
          `Upstream OAuth token request failed: ${msg}`,
        );
        if (err instanceof AppError) throw err;
        throw new AppError(msg, 502, "UPSTREAM_OAUTH_ERROR");
      }

      const parsed = await parseTokenResponse(tokenRes);
      if (!parsed.ok) {
        const msg = `Client credentials token error (${parsed.errorCode}): ${parsed.errorDescription}`;
        this.markAuthFailure(
          row.id,
          parsed.isInvalidGrant
            ? UpstreamOAuthStatus.EXPIRED
            : UpstreamOAuthStatus.ERROR,
          msg,
        );
        throw new AppError(
          msg,
          parsed.isInvalidGrant ? 401 : 502,
          "UPSTREAM_OAUTH_ERROR",
        );
      }

      const now = Date.now();
      const nextMeta: StoredUpstreamOAuthMeta = {
        ...meta,
        status: UpstreamOAuthStatus.CONNECTED,
        issuerUrl,
        tokenUrl,
        scopes: parsed.token.scope ?? scopes,
        tokenEndpointAuthMethod: authMethod,
        tokenExpiresAt: parsed.token.expiresAt,
        connectedAt: meta.connectedAt ?? now,
        lastError: null,
      };
      const nextSecrets: EncryptedProviderAuthPayload = {
        ...secrets,
        oauthAccessToken: parsed.token.accessToken,
      };

      db.transaction((tx) => {
        tx.update(mcpProviders)
          .set({
            oauthMetaJson: JSON.stringify(nextMeta),
            encryptedAuthJson: encryptProviderAuthPayload(nextSecrets),
            updatedAt: now,
          })
          .where(eq(mcpProviders.id, row.id))
          .run();
      });

      sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
        id: row.id,
        slug: row.slug,
        action: "oauth_refreshed",
        oauthStatus: UpstreamOAuthStatus.CONNECTED,
      });

      return parsed.token.accessToken;
    }

    // OAUTH2_AUTH_CODE refresh flow
    if (!secrets.oauthAccessToken && !secrets.oauthRefreshToken) {
      throw new AppError(
        `Provider '${row.name}' requires OAuth authorization before syncing or calling tools`,
        401,
        "UPSTREAM_OAUTH_NOT_CONNECTED",
      );
    }

    if (!secrets.oauthRefreshToken || !meta.tokenUrl || !meta.clientId) {
      const msg =
        "Upstream OAuth access token expired and no refresh token is available; re-authorization is required";
      this.markAuthFailure(row.id, UpstreamOAuthStatus.EXPIRED, msg);
      throw new AppError(msg, 401, "UPSTREAM_OAUTH_EXPIRED");
    }

    const authMethod = chooseTokenEndpointAuthMethod(
      [],
      Boolean(secrets.oauthClientSecret),
      meta.tokenEndpointAuthMethod,
    );

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: secrets.oauthRefreshToken,
      resource,
    });
    if (meta.scopes) {
      body.set("scope", meta.scopes);
    }
    applyClientAuthToTokenRequest(
      headers,
      body,
      meta.clientId,
      secrets.oauthClientSecret,
      authMethod,
    );

    let tokenRes: Response;
    try {
      tokenRes = await oauthFetch(meta.tokenUrl, row.allowPrivateNetwork, {
        method: "POST",
        headers,
        body: body.toString(),
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.markAuthFailure(
        row.id,
        UpstreamOAuthStatus.ERROR,
        `Upstream OAuth token refresh failed: ${msg}`,
      );
      if (err instanceof AppError) throw err;
      throw new AppError(msg, 502, "UPSTREAM_OAUTH_ERROR");
    }

    const parsed = await parseTokenResponse(tokenRes);
    if (!parsed.ok) {
      const msg = `Token refresh failed (${parsed.errorCode}): ${parsed.errorDescription}`;
      this.markAuthFailure(
        row.id,
        parsed.isInvalidGrant
          ? UpstreamOAuthStatus.EXPIRED
          : UpstreamOAuthStatus.ERROR,
        msg,
        undefined,
        parsed.isInvalidGrant,
      );
      throw new AppError(
        msg,
        parsed.isInvalidGrant ? 401 : 502,
        parsed.isInvalidGrant
          ? "UPSTREAM_OAUTH_EXPIRED"
          : "UPSTREAM_OAUTH_ERROR",
      );
    }

    const now = Date.now();
    const nextMeta: StoredUpstreamOAuthMeta = {
      ...meta,
      status: UpstreamOAuthStatus.CONNECTED,
      scopes: parsed.token.scope ?? meta.scopes,
      tokenExpiresAt: parsed.token.expiresAt,
      lastError: null,
    };
    const nextSecrets: EncryptedProviderAuthPayload = {
      ...secrets,
      oauthAccessToken: parsed.token.accessToken,
      oauthRefreshToken:
        parsed.token.refreshToken ?? secrets.oauthRefreshToken,
    };

    db.transaction((tx) => {
      tx.update(mcpProviders)
        .set({
          oauthMetaJson: JSON.stringify(nextMeta),
          encryptedAuthJson: encryptProviderAuthPayload(nextSecrets),
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, row.id))
        .run();
    });

    AuditService.record({
      category: AuditCategory.AUTH_ACCESS,
      action: "provider.oauth.refreshed",
      authType: AuditAuthType.ANONYMOUS,
      clientId: "privatemcp-gateway",
      clientName: "PrivateMCP Upstream OAuth",
      providerId: row.slug,
      targetType: "provider",
      targetId: row.id,
      toolName: "provider.oauth.refreshed",
      status: AuditStatus.SUCCESS,
      args: {
        authType: row.authType,
        rotatedRefreshToken: Boolean(parsed.token.refreshToken),
        tokenExpiresAt: parsed.token.expiresAt,
      },
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: row.id,
      slug: row.slug,
      action: "oauth_refreshed",
      oauthStatus: UpstreamOAuthStatus.CONNECTED,
    });

    return parsed.token.accessToken;
  }

  static async disconnect(
    providerId: string,
    actor?: UserProfile,
  ): Promise<void> {
    const row = this.getProviderOrThrow(providerId);
    if (!isOAuthUpstreamAuthType(row.authType)) {
      throw new AppError(
        `Provider '${row.name}' does not use OAuth 2.1 authentication`,
        400,
        "INVALID_OAUTH_PROVIDER",
      );
    }

    const meta = parseStoredOAuthMeta(row.oauthMetaJson);
    const secrets = decryptProviderAuthPayload(row.encryptedAuthJson);
    const now = Date.now();

    const nextMeta: StoredUpstreamOAuthMeta = {
      ...meta,
      status:
        row.authType === UpstreamAuthType.OAUTH2_AUTH_CODE || meta.clientId
          ? UpstreamOAuthStatus.PENDING_AUTHORIZATION
          : UpstreamOAuthStatus.NOT_CONFIGURED,
      tokenExpiresAt: null,
      connectedAt: null,
      lastError: null,
    };
    const nextSecrets: EncryptedProviderAuthPayload = {
      ...secrets,
      oauthAccessToken: undefined,
      oauthRefreshToken: undefined,
    };

    db.transaction((tx) => {
      tx.update(mcpProviders)
        .set({
          oauthMetaJson: JSON.stringify(nextMeta),
          encryptedAuthJson: encryptProviderAuthPayload(nextSecrets),
          updatedAt: now,
        })
        .where(eq(mcpProviders.id, row.id))
        .run();

      tx.delete(upstreamOAuthStates)
        .where(eq(upstreamOAuthStates.providerId, row.id))
        .run();
    });

    await upstreamHttpPool.evict(row.id);

    AuditService.recordAdminMutation({
      actor,
      action: "provider.oauth.disconnected",
      targetType: "provider",
      targetId: row.id,
      providerId: row.slug,
      details: { authType: row.authType },
    });

    sseManager.broadcast(SseEventType.PROVIDER_UPDATED, {
      id: row.id,
      slug: row.slug,
      action: "oauth_disconnected",
      oauthStatus: nextMeta.status,
    });
  }
}
