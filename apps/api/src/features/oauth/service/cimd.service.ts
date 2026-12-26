import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import jwt, { type Algorithm } from "jsonwebtoken";
import { CONFIG } from "../../../common/config/index.js";
import { AppError } from "../../../common/errors/index.js";
import { isValidOAuthRedirectUri } from "../dto/oauth.dto.js";

export interface JsonWebKeySet {
  keys: Array<Record<string, unknown>>;
}

export interface CimdDocument {
  client_id: string;
  client_name?: string;
  redirect_uris: string[];
  grant_types?: string[];
  response_types?: string[];
  token_endpoint_auth_method: "none" | "private_key_jwt";
  jwks_uri?: string;
  jwks?: JsonWebKeySet;
  scope?: string;
}

const MAX_CIMD_BYTES = 128 * 1024;
const CIMD_TIMEOUT_MS = 5000;

export type ClientAssertionAlg =
  | "RS256"
  | "RS384"
  | "RS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "ES256"
  | "ES384"
  | "ES512"
  | "EdDSA";

export const ALLOWED_CLIENT_ASSERTION_ALGS: ClientAssertionAlg[] = [
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
];

export const JWT_BEARER_ASSERTION_TYPE =
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

interface CachedJwks {
  keys: Array<Record<string, unknown>>;
  expiresAt: number;
}
const jwksCache = new Map<string, CachedJwks>();
// Bounded replay-prevention cache for RFC 7523 client_assertion jti values
const seenAssertionJtis = new Map<string, number>();

function checkAndRecordJti(clientId: string, jti: unknown, expSec: number): void {
  if (typeof jti !== "string" || !jti.trim()) return;
  const now = Date.now();

  if (seenAssertionJtis.size > 2000) {
    for (const [key, expiresAt] of seenAssertionJtis) {
      if (expiresAt <= now) seenAssertionJtis.delete(key);
    }
  }

  const cacheKey = `${clientId}:${jti.trim()}`;
  const existingExp = seenAssertionJtis.get(cacheKey);
  if (existingExp && existingExp > now) {
    throw new AppError(
      "client_assertion jti replay detected",
      401,
      "INVALID_CLIENT",
    );
  }
  seenAssertionJtis.set(cacheKey, Math.max(now + 60_000, expSec * 1000 + 30_000));
}

export function isCimdClientId(clientId: string): boolean {
  if (!clientId.startsWith("https://")) return false;
  try {
    const parsed = new URL(clientId);
    return (
      parsed.protocol === "https:" &&
      Boolean(parsed.hostname) &&
      parsed.pathname.length > 1 &&
      !parsed.username &&
      !parsed.password &&
      !parsed.hash
    );
  } catch {
    return false;
  }
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const trimmed = rawIp.trim();
  const ip =
    trimmed.startsWith("[") && trimmed.endsWith("]")
      ? trimmed.slice(1, -1)
      : trimmed;

  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split(".").map((n) => Number.parseInt(n, 10));
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && c === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("ff")) return true;
    if (
      lower.startsWith("fe8") ||
      lower.startsWith("fe9") ||
      lower.startsWith("fea") ||
      lower.startsWith("feb")
    ) {
      return true;
    }
    // NAT64 well-known prefix (64:ff9b::/96), 6to4 (2002::/16), Teredo (2001:0::/32)
    if (
      lower.startsWith("64:ff9b:") ||
      lower.startsWith("2002:") ||
      lower.startsWith("2001:0:") ||
      lower.startsWith("2001:0000:") ||
      lower.startsWith("2001::")
    ) {
      return true;
    }
    if (lower.startsWith("::ffff:")) {
      const rest = lower.slice(7);
      if (net.isIPv4(rest)) {
        return isPrivateOrReservedIp(rest);
      }
      // Handle Node URL normalized hex IPv4-mapped IPv6 (e.g. ::ffff:7f00:1)
      const hexParts = rest.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0]!, 16);
        const lo = Number.parseInt(hexParts[1]!, 16);
        if (
          Number.isFinite(hi) &&
          Number.isFinite(lo) &&
          hi >= 0 &&
          hi <= 0xffff &&
          lo >= 0 &&
          lo <= 0xffff
        ) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIp(ipv4);
        }
      }
      return true;
    }
    return false;
  }

  return true;
}

export async function assertSafePublicHttpsUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AppError("Invalid HTTPS URL", 400, "INVALID_CLIENT");
  }

  if (parsed.protocol !== "https:") {
    throw new AppError("CIMD/JWKS URL must use https://", 400, "INVALID_CLIENT");
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new AppError(
      "CIMD/JWKS URL must not contain credentials or fragment",
      400,
      "INVALID_CLIENT",
    );
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new AppError(
      "CIMD/JWKS hostname is blocked by SSRF protection",
      400,
      "INVALID_CLIENT",
    );
  }

  const unbracketed =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (net.isIP(unbracketed)) {
    if (isPrivateOrReservedIp(unbracketed)) {
      throw new AppError(
        "CIMD/JWKS IP is blocked by SSRF protection",
        400,
        "INVALID_CLIENT",
      );
    }
    return parsed;
  }

  let addresses: Array<{ address: string }>;
  try {
    addresses = await dns.lookup(unbracketed, { all: true });
  } catch {
    throw new AppError(
      `Failed to resolve CIMD/JWKS host '${host}'`,
      400,
      "INVALID_CLIENT",
    );
  }

  if (addresses.length === 0) {
    throw new AppError(
      "CIMD/JWKS host resolved to no addresses",
      400,
      "INVALID_CLIENT",
    );
  }

  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new AppError(
        "CIMD/JWKS host resolves to a private/reserved IP (blocked by SSRF protection)",
        400,
        "INVALID_CLIENT",
      );
    }
  }

  return parsed;
}

async function fetchJsonWithSsrfGuard(rawUrl: string, label: string): Promise<unknown> {
  const safeUrl = await assertSafePublicHttpsUrl(rawUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CIMD_TIMEOUT_MS);

  try {
    const res = await fetch(safeUrl.toString(), {
      method: "GET",
      redirect: "error",
      headers: {
        Accept: "application/json",
        "User-Agent": "PrivateMCP-OAuth-CIMD/1.0",
      },
      signal: controller.signal,
    });

    if (!res.ok) {
      throw new AppError(
        `Failed to fetch ${label} (HTTP ${res.status})`,
        400,
        "INVALID_CLIENT",
      );
    }

    const contentLength = Number(res.headers.get("content-length") ?? "0");
    if (contentLength > MAX_CIMD_BYTES) {
      throw new AppError(`${label} exceeds size limit`, 400, "INVALID_CLIENT");
    }

    const rawText = await res.text();
    if (Buffer.byteLength(rawText, "utf8") > MAX_CIMD_BYTES) {
      throw new AppError(`${label} exceeds size limit`, 400, "INVALID_CLIENT");
    }

    try {
      return JSON.parse(rawText);
    } catch {
      throw new AppError(`${label} is not valid JSON`, 400, "INVALID_CLIENT");
    }
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError(
      `Unable to fetch ${label}: ${err instanceof Error ? err.message : String(err)}`,
      400,
      "INVALID_CLIENT",
    );
  } finally {
    clearTimeout(timer);
  }
}

export function validateCimdDocument(
  expectedClientId: string,
  doc: unknown,
): CimdDocument {
  if (!doc || typeof doc !== "object") {
    throw new AppError(
      "CIMD metadata document must be a JSON object",
      400,
      "INVALID_CLIENT",
    );
  }

  const obj = doc as Record<string, unknown>;
  if (obj.client_id !== expectedClientId) {
    throw new AppError(
      "CIMD metadata client_id does not exactly match requested client_id URL",
      400,
      "INVALID_CLIENT",
    );
  }

  if (!Array.isArray(obj.redirect_uris) || obj.redirect_uris.length === 0) {
    throw new AppError(
      "CIMD metadata must contain a non-empty redirect_uris array",
      400,
      "INVALID_CLIENT",
    );
  }

  const redirectUris = obj.redirect_uris.map((u) => String(u));
  for (const uri of redirectUris) {
    if (!isValidOAuthRedirectUri(uri)) {
      throw new AppError(
        `CIMD metadata contains an unsafe redirect_uri: '${uri}'`,
        400,
        "INVALID_REDIRECT_URI",
      );
    }
  }

  const rawAuthMethod =
    typeof obj.token_endpoint_auth_method === "string"
      ? obj.token_endpoint_auth_method
      : "none";

  if (rawAuthMethod !== "none" && rawAuthMethod !== "private_key_jwt") {
    throw new AppError(
      `Unsupported CIMD token_endpoint_auth_method '${rawAuthMethod}'; supported methods are 'none' and 'private_key_jwt'`,
      400,
      "INVALID_CLIENT",
    );
  }

  const jwksUri =
    typeof obj.jwks_uri === "string" && obj.jwks_uri.trim()
      ? obj.jwks_uri.trim()
      : undefined;

  let jwks: JsonWebKeySet | undefined;
  if (
    obj.jwks &&
    typeof obj.jwks === "object" &&
    Array.isArray((obj.jwks as { keys?: unknown }).keys)
  ) {
    jwks = {
      keys: (obj.jwks as { keys: Array<Record<string, unknown>> }).keys,
    };
  }

  if (rawAuthMethod === "private_key_jwt" && !jwksUri && !jwks) {
    throw new AppError(
      "CIMD client using 'private_key_jwt' must declare 'jwks_uri' or inline 'jwks'",
      400,
      "INVALID_CLIENT",
    );
  }

  return {
    client_id: expectedClientId,
    client_name:
      typeof obj.client_name === "string" && obj.client_name.trim()
        ? obj.client_name.trim().slice(0, 120)
        : new URL(expectedClientId).hostname,
    redirect_uris: redirectUris,
    grant_types: Array.isArray(obj.grant_types)
      ? obj.grant_types.map(String)
      : ["authorization_code", "refresh_token"],
    response_types: Array.isArray(obj.response_types)
      ? obj.response_types.map(String)
      : ["code"],
    token_endpoint_auth_method: rawAuthMethod,
    jwks_uri: jwksUri,
    jwks,
    scope: typeof obj.scope === "string" ? obj.scope : undefined,
  };
}

export async function fetchCimdDocument(clientId: string): Promise<CimdDocument> {
  const parsed = await fetchJsonWithSsrfGuard(clientId, "CIMD metadata document");
  const validated = validateCimdDocument(clientId, parsed);
  if (validated.jwks_uri) {
    await assertSafePublicHttpsUrl(validated.jwks_uri);
  }
  return validated;
}

async function loadJwksKeys(
  jwksUri: string | null,
  jwksJson: string | null,
  forceRefresh = false,
): Promise<Array<Record<string, unknown>>> {
  if (jwksJson) {
    try {
      const parsed = JSON.parse(jwksJson) as JsonWebKeySet;
      if (Array.isArray(parsed.keys) && parsed.keys.length > 0) {
        return parsed.keys;
      }
    } catch {
      // fall through to jwksUri
    }
  }

  if (!jwksUri) {
    throw new AppError("No JWKS configured for private_key_jwt client", 401, "INVALID_CLIENT");
  }

  const cached = jwksCache.get(jwksUri);
  if (!forceRefresh && cached && cached.expiresAt > Date.now()) {
    return cached.keys;
  }

  const parsed = (await fetchJsonWithSsrfGuard(jwksUri, "JWKS document")) as {
    keys?: unknown;
  };
  if (!parsed || !Array.isArray(parsed.keys) || parsed.keys.length === 0) {
    throw new AppError("JWKS document contains no keys", 401, "INVALID_CLIENT");
  }

  const keys = parsed.keys as Array<Record<string, unknown>>;
  jwksCache.set(jwksUri, {
    keys,
    expiresAt: Date.now() + 5 * 60 * 1000,
  });
  return keys;
}

export function extractClientIdFromAssertion(assertion: string): string | undefined {
  try {
    const decoded = jwt.decode(assertion) as { sub?: unknown; iss?: unknown } | null;
    if (typeof decoded?.sub === "string" && decoded.sub) return decoded.sub;
    if (typeof decoded?.iss === "string" && decoded.iss) return decoded.iss;
    return undefined;
  } catch {
    return undefined;
  }
}

export async function verifyPrivateKeyJwtAssertion(params: {
  clientId: string;
  assertionType: string | undefined;
  assertion: string | undefined;
  jwksUri: string | null;
  jwksJson: string | null;
  issuerOrigin?: string;
}): Promise<void> {
  if (params.assertionType !== JWT_BEARER_ASSERTION_TYPE || !params.assertion) {
    throw new AppError(
      "Valid client_assertion and client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer are required",
      401,
      "INVALID_CLIENT",
    );
  }

  const decodedComplete = jwt.decode(params.assertion, { complete: true }) as {
    header?: { alg?: string; kid?: string };
    payload?: { aud?: string | string[]; iss?: string; sub?: string };
  } | null;

  const alg = decodedComplete?.header?.alg;
  if (
    !alg ||
    !ALLOWED_CLIENT_ASSERTION_ALGS.includes(alg as ClientAssertionAlg)
  ) {
    throw new AppError(
      `Unsupported client_assertion JWT algorithm '${alg ?? "unknown"}'`,
      401,
      "INVALID_CLIENT",
    );
  }

  const kid = decodedComplete?.header?.kid;
  const basePublicUrl = (params.issuerOrigin || CONFIG.PUBLIC_URL).replace(
    /\/+$/,
    "",
  );
  const allowedAudiences = new Set([
    basePublicUrl,
    `${basePublicUrl}/oauth/token`,
  ]);

  const verifyAssertionPayload = (
    payload: {
      aud?: unknown;
      iss?: unknown;
      sub?: unknown;
      exp?: unknown;
      nbf?: unknown;
      jti?: unknown;
    },
  ): void => {
    if (typeof payload.exp !== "number") {
      throw new AppError(
        "client_assertion must include an exp claim",
        401,
        "INVALID_CLIENT",
      );
    }

    const audList = Array.isArray(payload.aud)
      ? payload.aud.filter((a): a is string => typeof a === "string")
      : typeof payload.aud === "string"
        ? [payload.aud]
        : [];

    const audMatched = audList.some((a) =>
      allowedAudiences.has(a.replace(/\/+$/, "")),
    );

    if (!audMatched) {
      throw new AppError(
        "client_assertion audience (aud) does not match token endpoint or issuer",
        401,
        "INVALID_CLIENT",
      );
    }

    checkAndRecordJti(params.clientId, payload.jti, payload.exp);
  };

  const verifyEdDsaJwt = (
    token: string,
    publicKey: crypto.KeyObject,
  ): {
    aud?: unknown;
    iss?: unknown;
    sub?: unknown;
    exp?: unknown;
    nbf?: unknown;
  } => {
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new Error("Malformed JWT");
    }
    const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
    const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
    const signature = Buffer.from(sigB64, "base64url");
    const ok = crypto.verify(null, signingInput, publicKey, signature);
    if (!ok) {
      throw new Error("Invalid EdDSA signature");
    }
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf8"),
    ) as {
      aud?: unknown;
      iss?: unknown;
      sub?: unknown;
      exp?: unknown;
      nbf?: unknown;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.iss !== params.clientId || payload.sub !== params.clientId) {
      throw new Error("iss/sub mismatch");
    }
    if (typeof payload.exp !== "number" || payload.exp + 30 < nowSec) {
      throw new Error("Token expired");
    }
    if (typeof payload.nbf === "number" && payload.nbf - 30 > nowSec) {
      throw new Error("Token not yet valid");
    }
    return payload;
  };

  const tryVerifyWithKeys = (keys: Array<Record<string, unknown>>): boolean => {
    const candidates = kid
      ? keys.filter((k) => k.kid === kid)
      : keys.filter((k) => !k.use || k.use === "sig");
    const listToTry = candidates.length > 0 ? candidates : keys;

    for (const jwk of listToTry) {
      try {
        const publicKey = crypto.createPublicKey({
          key: jwk as crypto.JsonWebKey,
          format: "jwk",
        });

        const verified =
          alg === "EdDSA"
            ? verifyEdDsaJwt(params.assertion!, publicKey)
            : (jwt.verify(params.assertion!, publicKey, {
                algorithms: [alg as Algorithm],
                issuer: params.clientId,
                subject: params.clientId,
                clockTolerance: 30,
              }) as {
                aud?: unknown;
                iss?: unknown;
                sub?: unknown;
                exp?: unknown;
                nbf?: unknown;
              });

        verifyAssertionPayload(verified);
        return true;
      } catch (err) {
        if (err instanceof AppError) throw err;
        // try next key
      }
    }
    return false;
  };

  let keys = await loadJwksKeys(params.jwksUri, params.jwksJson, false);
  if (tryVerifyWithKeys(keys)) return;

  // Retry once with fresh JWKS fetch in case the provider rotated keys
  if (params.jwksUri) {
    keys = await loadJwksKeys(params.jwksUri, null, true);
    if (tryVerifyWithKeys(keys)) return;
  }

  throw new AppError(
    "client_assertion signature verification failed",
    401,
    "INVALID_CLIENT",
  );
}
