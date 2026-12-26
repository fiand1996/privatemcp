import jwt from "jsonwebtoken";
import * as oidc from "openid-client";
import { count, eq, or, sql } from "drizzle-orm";
import { AuthConfigInfo, UserProfile, UserRole } from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import { users } from "../schema/auth.schema.js";
import { CONFIG } from "../../../common/config/index.js";
import {
  hashPassword,
  randomId,
  verifyPassword,
} from "../../../common/crypto/index.js";
import { createScopedLogger } from "../../../common/logger/index.js";
import {
  AppError,
  ForbiddenError,
  UnauthorizedError,
} from "../../../common/errors/index.js";
import type {
  ChangePasswordInput,
  PasswordLoginInput,
  SetupAdminInput,
} from "../dto/auth.dto.js";

const log = createScopedLogger("AuthService");

export interface SessionJwtPayload {
  userId: string;
  sub: string;
  role: UserRole;
  tokenVersion?: number;
  type: "dashboard_session";
}

interface OidcTransaction {
  codeVerifier: string;
  state: string;
  returnTo: string;
}

let cachedOidcConfig: oidc.Configuration | null = null;

async function getOidcConfig(): Promise<oidc.Configuration> {
  if (!CONFIG.OIDC.ENABLED) {
    throw new AppError(
      "OIDC is not configured. Set OIDC_ISSUER_URL and OIDC_CLIENT_ID.",
      400,
      "OIDC_NOT_CONFIGURED",
    );
  }
  if (cachedOidcConfig) return cachedOidcConfig;

  const issuerUrl = new URL(CONFIG.OIDC.ISSUER_URL);
  const clientAuth = CONFIG.OIDC.CLIENT_SECRET
    ? oidc.ClientSecretPost(CONFIG.OIDC.CLIENT_SECRET)
    : oidc.None();

  cachedOidcConfig = await oidc.discovery(
    issuerUrl,
    CONFIG.OIDC.CLIENT_ID,
    undefined,
    clientAuth,
  );
  log.info({ issuer: CONFIG.OIDC.ISSUER_URL }, "OIDC discovery succeeded");
  return cachedOidcConfig;
}

function toUserProfile(row: typeof users.$inferSelect): UserProfile {
  return {
    id: row.id,
    sub: row.sub,
    username: row.username,
    email: row.email,
    name: row.name,
    picture: row.picture,
    role: row.role,
    provider: row.provider,
    hasPassword: Boolean(row.passwordHash),
    createdAt: row.createdAt,
    lastLoginAt: row.lastLoginAt,
  };
}

export class AuthService {
  static isSetupRequired(): boolean {
    const total = db.select({ total: count() }).from(users).get()?.total ?? 0;
    return total === 0;
  }

  static getConfigInfo(): AuthConfigInfo {
    return {
      setupRequired: AuthService.isSetupRequired(),
      oidcEnabled: CONFIG.OIDC.ENABLED,
      oidcProviderName: CONFIG.OIDC.PROVIDER_NAME,
      issuerUrl: CONFIG.PUBLIC_URL,
      mcpEndpoint: `${CONFIG.PUBLIC_URL}/mcp`,
      mcpReadonlyEndpoint: `${CONFIG.PUBLIC_URL}/mcp-readonly`,
    };
  }

  static ensureBootstrapAdminIfConfigured(): void {
    const { USERNAME, EMAIL, PASSWORD } = CONFIG.ADMIN_BOOTSTRAP;
    if (!USERNAME || !PASSWORD) return;
    if (!AuthService.isSetupRequired()) return;
    if (PASSWORD.length < 8) {
      log.warn(
        "ADMIN_PASSWORD is shorter than 8 characters; skipping bootstrap admin creation",
      );
      return;
    }

    const now = Date.now();
    const id = randomId("usr");
    db.insert(users)
      .values({
        id,
        sub: `local:${USERNAME}`,
        username: USERNAME,
        email: EMAIL || null,
        passwordHash: hashPassword(PASSWORD),
        name: USERNAME,
        picture: null,
        role: UserRole.ADMIN,
        provider: "local",
        createdAt: now,
        lastLoginAt: now,
      })
      .onConflictDoNothing()
      .run();

    log.info(
      { username: USERNAME },
      "Bootstrapped initial admin user from environment variables",
    );
  }

  static signSessionToken(user: UserProfile, tokenVersion?: number): string {
    const resolvedVersion =
      tokenVersion ??
      db
        .select({ tokenVersion: users.tokenVersion })
        .from(users)
        .where(eq(users.id, user.id))
        .get()?.tokenVersion ??
      0;

    const payload: SessionJwtPayload = {
      userId: user.id,
      sub: user.sub,
      role: user.role,
      tokenVersion: resolvedVersion,
      type: "dashboard_session",
    };
    return jwt.sign(payload, CONFIG.JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: CONFIG.SESSION_TTL_SECONDS,
    });
  }

  static verifySessionToken(token: string): SessionJwtPayload {
    try {
      const decoded = jwt.verify(token, CONFIG.JWT_SECRET, {
        algorithms: ["HS256"],
      }) as SessionJwtPayload;
      if (decoded.type !== "dashboard_session" || !decoded.userId) {
        throw new UnauthorizedError("Invalid dashboard session token");
      }
      return decoded;
    } catch {
      throw new UnauthorizedError("Invalid or expired session");
    }
  }

  static async getUserById(userId: string): Promise<UserProfile | null> {
    const row = db.select().from(users).where(eq(users.id, userId)).get();
    return row ? toUserProfile(row) : null;
  }

  static async getUserForSession(
    userId: string,
  ): Promise<{ user: UserProfile; tokenVersion: number } | null> {
    const row = db.select().from(users).where(eq(users.id, userId)).get();
    return row
      ? { user: toUserProfile(row), tokenVersion: row.tokenVersion }
      : null;
  }

  static revokeUserSessions(userId: string): void {
    db.update(users)
      .set({ tokenVersion: sql`${users.tokenVersion} + 1` })
      .where(eq(users.id, userId))
      .run();
  }

  static setupInitialAdmin(input: SetupAdminInput): UserProfile {
    const now = Date.now();
    const id = randomId("usr");
    const username = input.username.trim().toLowerCase();
    const email = input.email?.trim().toLowerCase() || null;
    const passwordHash = hashPassword(input.password);

    const created = db.transaction((tx) => {
      const total =
        tx.select({ total: count() }).from(users).get()?.total ?? 0;
      if (total > 0) {
        throw new ForbiddenError(
          "Initial admin setup has already been completed",
        );
      }

      tx.insert(users)
        .values({
          id,
          sub: `local:${username}`,
          username,
          email,
          passwordHash,
          name: input.name.trim(),
          picture: null,
          role: UserRole.ADMIN,
          provider: "local",
          createdAt: now,
          lastLoginAt: now,
        })
        .run();

      return tx.select().from(users).where(eq(users.id, id)).get()!;
    });

    return toUserProfile(created);
  }

  static loginWithPassword(input: PasswordLoginInput): UserProfile {
    const identifier = input.identifier.trim().toLowerCase();
    const row = db
      .select()
      .from(users)
      .where(
        or(
          eq(sql`lower(${users.username})`, identifier),
          eq(sql`lower(${users.email})`, identifier),
        ),
      )
      .get();

    const valid = verifyPassword(input.password, row?.passwordHash);
    if (!row || !valid) {
      throw new UnauthorizedError("Invalid username or password");
    }

    const now = Date.now();
    db.update(users)
      .set({ lastLoginAt: now })
      .where(eq(users.id, row.id))
      .run();

    const updated = db.select().from(users).where(eq(users.id, row.id)).get()!;
    return toUserProfile(updated);
  }

  static changePassword(
    userId: string,
    input: ChangePasswordInput,
  ): UserProfile {
    const existing = db.select().from(users).where(eq(users.id, userId)).get();
    if (!existing) {
      throw new UnauthorizedError("User not found");
    }

    if (existing.passwordHash) {
      if (
        !input.currentPassword ||
        !verifyPassword(input.currentPassword, existing.passwordHash)
      ) {
        throw new UnauthorizedError("Current password is incorrect");
      }
    }

    const nextUsername =
      input.username && input.username.trim()
        ? input.username.trim().toLowerCase()
        : existing.username;

    if (nextUsername && nextUsername !== existing.username) {
      const taken = db
        .select({ id: users.id })
        .from(users)
        .where(eq(sql`lower(${users.username})`, nextUsername))
        .get();
      if (taken && taken.id !== userId) {
        throw new AppError(
          `Username '${nextUsername}' is already in use`,
          409,
          "USERNAME_TAKEN",
        );
      }
    }

    const nextHash = hashPassword(input.newPassword);
    db.update(users)
      .set({
        username: nextUsername,
        passwordHash: nextHash,
        tokenVersion: sql`${users.tokenVersion} + 1`,
      })
      .where(eq(users.id, userId))
      .run();

    const updated = db.select().from(users).where(eq(users.id, userId)).get()!;
    return toUserProfile(updated);
  }

  static async upsertUser(params: {
    sub: string;
    email?: string | null;
    emailVerified?: boolean;
    name: string;
    picture?: string | null;
    provider: string;
  }): Promise<UserProfile> {
    const now = Date.now();
    const normalizedEmail = params.email?.trim().toLowerCase() || null;

    let existing = db
      .select()
      .from(users)
      .where(eq(users.sub, params.sub))
      .get();

    // Only auto-link OIDC login to an existing account by email when the IdP verified the email
    if (!existing && normalizedEmail && params.emailVerified === true) {
      existing = db
        .select()
        .from(users)
        .where(eq(sql`lower(${users.email})`, normalizedEmail))
        .get();
    }

    if (existing) {
      db.update(users)
        .set({
          email: normalizedEmail ?? existing.email,
          name: params.name || existing.name,
          picture: params.picture ?? existing.picture,
          lastLoginAt: now,
        })
        .where(eq(users.id, existing.id))
        .run();

      const updated = db
        .select()
        .from(users)
        .where(eq(users.id, existing.id))
        .get()!;
      return toUserProfile(updated);
    }

    const totalUsers =
      db.select({ total: count() }).from(users).get()?.total ?? 0;
    const role = totalUsers === 0 ? UserRole.ADMIN : UserRole.OPERATOR;
    const id = randomId("usr");

    db.insert(users)
      .values({
        id,
        sub: params.sub,
        username: null,
        email: normalizedEmail,
        passwordHash: null,
        name: params.name,
        picture: params.picture ?? null,
        role,
        provider: params.provider,
        createdAt: now,
        lastLoginAt: now,
      })
      .run();

    const created = db.select().from(users).where(eq(users.id, id)).get()!;
    return toUserProfile(created);
  }

  static async startOidcLogin(returnTo: string): Promise<{
    authorizationUrl: string;
    txToken: string;
  }> {
    const config = await getOidcConfig();
    const codeVerifier = oidc.randomPKCECodeVerifier();
    const codeChallenge = await oidc.calculatePKCECodeChallenge(codeVerifier);
    const state = oidc.randomState();

    const safeReturnTo =
      returnTo.startsWith("/") &&
      !returnTo.startsWith("//") &&
      !returnTo.startsWith("/\\") &&
      !/[\r\n\0]/.test(returnTo)
        ? returnTo
        : "/dashboard";

    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: CONFIG.OIDC.CALLBACK_URL,
      scope: CONFIG.OIDC.SCOPES,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
    });

    const tx: OidcTransaction = { codeVerifier, state, returnTo: safeReturnTo };
    const txToken = jwt.sign(tx, CONFIG.JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: 600,
    });
    return { authorizationUrl: url.toString(), txToken };
  }

  static async completeOidcCallback(
    currentUrl: URL,
    txToken: string,
  ): Promise<{ user: UserProfile; returnTo: string }> {
    let tx: OidcTransaction;
    try {
      tx = jwt.verify(txToken, CONFIG.JWT_SECRET, {
        algorithms: ["HS256"],
      }) as OidcTransaction;
    } catch {
      throw new UnauthorizedError("OIDC login session expired. Please retry.");
    }

    const config = await getOidcConfig();
    const tokens = await oidc.authorizationCodeGrant(config, currentUrl, {
      pkceCodeVerifier: tx.codeVerifier,
      expectedState: tx.state,
    });

    const claims = tokens.claims();
    if (!claims?.sub) {
      throw new UnauthorizedError(
        "OIDC provider did not return a subject claim",
      );
    }

    let email = typeof claims.email === "string" ? claims.email : null;
    let emailVerified = claims.email_verified === true;
    let name =
      typeof claims.name === "string"
        ? claims.name
        : typeof claims.preferred_username === "string"
          ? claims.preferred_username
          : email || claims.sub;
    let picture = typeof claims.picture === "string" ? claims.picture : null;

    if (tokens.access_token && (!email || !name || !emailVerified)) {
      try {
        const userInfo = await oidc.fetchUserInfo(
          config,
          tokens.access_token,
          claims.sub,
        );
        email = typeof userInfo.email === "string" ? userInfo.email : email;
        if (userInfo.email_verified === true) emailVerified = true;
        name =
          typeof userInfo.name === "string"
            ? userInfo.name
            : typeof userInfo.preferred_username === "string"
              ? userInfo.preferred_username
              : name;
        picture =
          typeof userInfo.picture === "string" ? userInfo.picture : picture;
      } catch (err) {
        log.warn(
          { err },
          "Failed to fetch OIDC userinfo; continuing with ID token claims",
        );
      }
    }

    // Enforce OIDC email / domain allowlist when configured
    const hasEmailAllowlist = CONFIG.OIDC.ALLOWED_EMAILS.length > 0;
    const hasDomainAllowlist = CONFIG.OIDC.ALLOWED_DOMAINS.length > 0;
    if (hasEmailAllowlist || hasDomainAllowlist) {
      const normalizedEmail = (email || "").trim().toLowerCase();
      const emailDomain = normalizedEmail.includes("@")
        ? normalizedEmail.split("@")[1]
        : "";

      const emailAllowed =
        hasEmailAllowlist &&
        normalizedEmail !== "" &&
        CONFIG.OIDC.ALLOWED_EMAILS.includes(normalizedEmail);
      const domainAllowed =
        hasDomainAllowlist &&
        emailDomain !== "" &&
        CONFIG.OIDC.ALLOWED_DOMAINS.includes(emailDomain);

      if (!emailAllowed && !domainAllowed) {
        log.warn(
          { email: normalizedEmail, sub: claims.sub },
          "OIDC user blocked by allowlist",
        );
        throw new ForbiddenError(
          "Your account is not authorized to access PrivateMCP",
        );
      }
    }

    const user = await AuthService.upsertUser({
      sub: `oidc:${CONFIG.OIDC.ISSUER_URL}:${claims.sub}`,
      email,
      emailVerified,
      name,
      picture,
      provider: CONFIG.OIDC.PROVIDER_NAME,
    });

    return { user, returnTo: tx.returnTo };
  }
}
