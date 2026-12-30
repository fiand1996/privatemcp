import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

function loadLocalEnvFile(): void {
  if (typeof process.loadEnvFile !== "function") return;

  const isProd = process.env.NODE_ENV === "production";
  const candidates = isProd
    ? [resolve(process.cwd(), ".env"), "/app/.env", "/app/data/.env"]
    : [
        resolve(process.cwd(), ".env"),
        resolve(import.meta.dirname, "../../../.env"),
        resolve(import.meta.dirname, "../../../../.env"),
        resolve(import.meta.dirname, "../../../../../../.env"),
      ];

  for (const envPath of candidates) {
    if (!existsSync(envPath)) continue;
    try {
      process.loadEnvFile(envPath);
      return;
    } catch {
      // try next candidate
    }
  }
}

loadLocalEnvFile();

function resolveAppVersion(): string {
  const envVersion = (process.env.APP_VERSION || "").trim();
  if (envVersion) return envVersion;

  const candidates = [
    resolve(import.meta.dirname, "../../../package.json"),
    resolve(import.meta.dirname, "../../../../package.json"),
  ];

  for (const pkgPath of candidates) {
    if (!existsSync(pkgPath)) continue;
    try {
      const parsed = JSON.parse(readFileSync(pkgPath, "utf8")) as {
        name?: string;
        version?: string;
      };
      if (
        parsed.name === "api" &&
        typeof parsed.version === "string" &&
        parsed.version.trim()
      ) {
        return parsed.version.trim();
      }
    } catch {
      // try next candidate
    }
  }

  return "0.1.0";
}

function parseBool(value: string | undefined, defaultValue: boolean): boolean {
  if (value === undefined) return defaultValue;
  return value.toLowerCase() === "true" || value === "1";
}

function parseIntEnv(value: string | undefined, defaultValue: number): number {
  const parsed = Number.parseInt(value ?? "", 10);
  return Number.isFinite(parsed) ? parsed : defaultValue;
}

function parseOptionalNonNegativeIntEnv(
  value: string | undefined,
): number | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function parseCsvEnv(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PROD = NODE_ENV === "production";

const PORT = parseIntEnv(process.env.PORT, 3400);
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(
  /\/+$/,
  "",
);

const OIDC_ISSUER_URL = (process.env.OIDC_ISSUER_URL || "").trim();
const OIDC_CLIENT_ID = (process.env.OIDC_CLIENT_ID || "").trim();
const OIDC_CLIENT_SECRET = (process.env.OIDC_CLIENT_SECRET || "").trim();

const oidcConfigured = Boolean(OIDC_ISSUER_URL && OIDC_CLIENT_ID);

const DEFAULT_JWT_SECRET = "dev-privatemcp-jwt-secret-change-in-production";
const DEFAULT_ENC_KEY = "dev-privatemcp-enc-key-change-in-production";

const INSECURE_PLACEHOLDERS = new Set([
  DEFAULT_JWT_SECRET,
  DEFAULT_ENC_KEY,
  "change-me-in-production-jwt-secret-32-chars",
  "change-me-in-production-enc-key-32-chars",
]);

export const CONFIG = {
  APP_VERSION: resolveAppVersion(),
  NODE_ENV,
  IS_PROD,
  PORT,
  HOSTNAME: process.env.HOSTNAME || "0.0.0.0",
  PUBLIC_URL,
  API_PREFIX: "/api/v1",
  CORS_ORIGINS: parseCsvEnv(process.env.CORS_ORIGIN),
  ENABLE_SWAGGER: parseBool(process.env.ENABLE_SWAGGER, !IS_PROD),
  ENABLE_LOCAL_SERVER: parseBool(process.env.ENABLE_LOCAL_SERVER, false),
  LOCAL_EXEC_UID: parseOptionalNonNegativeIntEnv(process.env.LOCAL_EXEC_UID),
  LOCAL_EXEC_GID: parseOptionalNonNegativeIntEnv(process.env.LOCAL_EXEC_GID),
  ENABLE_STDIO_PROVIDERS: parseBool(
    process.env.ENABLE_STDIO_PROVIDERS,
    !IS_PROD,
  ),
  UPSTREAM_DEFAULT_TIMEOUT_MS: parseIntEnv(
    process.env.UPSTREAM_DEFAULT_TIMEOUT_MS,
    30_000,
  ),
  UPSTREAM_HTTP_IDLE_TIMEOUT_MS: parseIntEnv(
    process.env.UPSTREAM_HTTP_IDLE_TIMEOUT_MS,
    5 * 60 * 1000,
  ),
  STDIO_IDLE_TIMEOUT_MS: parseIntEnv(
    process.env.STDIO_IDLE_TIMEOUT_MS,
    5 * 60 * 1000,
  ),
  AUDIT_RETENTION_DAYS: parseIntEnv(process.env.AUDIT_RETENTION_DAYS, 90),
  TRUST_CF_CONNECTING_IP: parseBool(process.env.TRUST_CF_CONNECTING_IP, true),
  DATABASE_URL: process.env.DATABASE_URL || "./data/app.db",
  JWT_SECRET: process.env.JWT_SECRET || DEFAULT_JWT_SECRET,
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY || DEFAULT_ENC_KEY,
  METRICS_API_KEY: (process.env.METRICS_API_KEY || "").trim(),
  ADMIN_BOOTSTRAP: {
    USERNAME: (process.env.ADMIN_USERNAME || "").trim().toLowerCase(),
    EMAIL: (process.env.ADMIN_EMAIL || "").trim().toLowerCase(),
    PASSWORD: process.env.ADMIN_PASSWORD || "",
  },
  OIDC: {
    ENABLED: oidcConfigured,
    PROVIDER_NAME: process.env.OIDC_PROVIDER_NAME || "OIDC",
    ISSUER_URL: OIDC_ISSUER_URL,
    CLIENT_ID: OIDC_CLIENT_ID,
    CLIENT_SECRET: OIDC_CLIENT_SECRET,
    SCOPES: process.env.OIDC_SCOPES || "openid profile email",
    CALLBACK_URL: `${PUBLIC_URL}/api/v1/auth/oidc/callback`,
    ALLOWED_EMAILS: parseCsvEnv(process.env.OIDC_ALLOWED_EMAILS),
    ALLOWED_DOMAINS: parseCsvEnv(process.env.OIDC_ALLOWED_DOMAINS),
  },
  MCP: {
    ACCESS_TOKEN_TTL_SECONDS: parseIntEnv(
      process.env.MCP_ACCESS_TOKEN_TTL_SECONDS,
      3600,
    ),
    REFRESH_TOKEN_TTL_SECONDS: parseIntEnv(
      process.env.MCP_REFRESH_TOKEN_TTL_SECONDS,
      2592000,
    ),
    AUTH_CODE_TTL_SECONDS: 300,
    CONSENT_TTL_SECONDS: 600,
    EXEC_TIMEOUT_MS: parseIntEnv(process.env.MCP_EXEC_TIMEOUT_MS, 60000),
    MAX_OUTPUT_BYTES: parseIntEnv(process.env.MCP_MAX_OUTPUT_BYTES, 256 * 1024),
    MAX_REGISTERED_CLIENTS: parseIntEnv(
      process.env.MCP_MAX_REGISTERED_CLIENTS,
      200,
    ),
    FILE_REVISIONS_TTL_DAYS: parseIntEnv(
      process.env.FILE_REVISIONS_TTL_DAYS,
      7,
    ),
    MAX_REVISIONS_PER_FILE: parseIntEnv(
      process.env.MAX_REVISIONS_PER_FILE,
      20,
    ),
    RATE_LIMIT_PER_MIN: parseIntEnv(process.env.MCP_RATE_LIMIT_PER_MIN, 120),
  },
  SESSION_COOKIE_NAME: "privatemcp_session",
  SESSION_TTL_SECONDS: 60 * 60 * 24 * 7,
} as const;

export function assertSecureProductionConfig(): void {
  if (!CONFIG.IS_PROD) return;

  const problems: string[] = [];

  if (
    CONFIG.JWT_SECRET.length < 32 ||
    INSECURE_PLACEHOLDERS.has(CONFIG.JWT_SECRET)
  ) {
    problems.push(
      "JWT_SECRET must be set to a random secret of at least 32 characters in production.",
    );
  }

  if (
    CONFIG.ENCRYPTION_KEY.length < 32 ||
    INSECURE_PLACEHOLDERS.has(CONFIG.ENCRYPTION_KEY)
  ) {
    problems.push(
      "ENCRYPTION_KEY must be set to a random secret of at least 32 characters in production.",
    );
  }

  if (CONFIG.JWT_SECRET === CONFIG.ENCRYPTION_KEY) {
    problems.push(
      "JWT_SECRET and ENCRYPTION_KEY must be distinct secrets in production.",
    );
  }

  if (problems.length > 0) {
    throw new Error(
      `Insecure production configuration:\n- ${problems.join("\n- ")}`,
    );
  }
}
