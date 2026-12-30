import { desc, eq, inArray } from "drizzle-orm";
import {
  MCP_SCOPES,
  McpAuthType,
  McpScope,
  SseEventType,
  UserRole,
  type ApiKeyRecord,
  type CreateApiKeyResponse,
  type UserProfile,
} from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import { apiKeys } from "../schema/api-keys.schema.js";
import { users } from "../../auth/schema/auth.schema.js";
import { servers } from "../../servers/schema/servers.schema.js";
import { EndpointsService } from "../../endpoints/service/endpoints.service.js";
import { CONFIG } from "../../../common/config/index.js";
import { randomId, randomToken, sha256Hex } from "../../../common/crypto/index.js";
import {
  AppError,
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
} from "../../../common/errors/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import type { VerifiedMcpToken } from "../../oauth/service/oauth.service.js";
import type { CreateApiKeyDto } from "../dto/api-keys.dto.js";

export const API_KEY_PREFIX = "pmcp_k_";

function parseScopes(scopeStr: string): McpScope[] {
  const valid = new Set<string>(MCP_SCOPES);
  const parsed = scopeStr
    .split(/\s+/)
    .map((s) => s.trim())
    .filter((s): s is McpScope => valid.has(s));
  return parsed.length > 0 ? Array.from(new Set(parsed)) : [McpScope.READ];
}

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class ApiKeysService {
  static isApiKey(rawCredential: string): boolean {
    return rawCredential.startsWith(API_KEY_PREFIX);
  }

  static create(
    user: UserProfile,
    input: CreateApiKeyDto,
  ): CreateApiKeyResponse {
    const requestedScopes = Array.from(new Set(input.scopes));

    if (user.role === UserRole.VIEWER) {
      const hasNonRead = requestedScopes.some((s) => s !== McpScope.READ);
      if (hasNonRead) {
        throw new ForbiddenError(
          "Viewers can only create read-only (mcp:read) API keys",
        );
      }
    }

    if (
      user.role !== UserRole.ADMIN &&
      requestedScopes.includes(McpScope.ADMIN)
    ) {
      throw new ForbiddenError("Only admins can issue mcp:admin API keys");
    }

    const rawEndpointSlug = input.endpointSlug?.trim().toLowerCase() || null;
    let endpointReadonly = false;
    if (rawEndpointSlug) {
      if (rawEndpointSlug === "mcp-readonly") {
        endpointReadonly = true;
      } else if (rawEndpointSlug !== "mcp") {
        const ep = EndpointsService.getActiveBySlug(rawEndpointSlug);
        endpointReadonly = ep.readonlyOnly;
      }
    }

    const readonlyOnly =
      Boolean(input.readonlyOnly) ||
      endpointReadonly ||
      user.role === UserRole.VIEWER;
    const effectiveScopes = readonlyOnly ? [McpScope.READ] : requestedScopes;

    const uniqueServerIds = Array.from(new Set(input.allowedServerIds));
    if (uniqueServerIds.length > 0) {
      const existingServers = db
        .select({ id: servers.id })
        .from(servers)
        .where(inArray(servers.id, uniqueServerIds))
        .all();
      const existingIds = new Set(existingServers.map((s) => s.id));
      const missing = uniqueServerIds.filter((id) => !existingIds.has(id));
      if (missing.length > 0) {
        throw new AppError(
          `Unknown server ID(s): ${missing.join(", ")}`,
          400,
          "INVALID_SERVER",
        );
      }
    }

    const uniqueModules = Array.from(new Set(input.allowedModules ?? []));
    const id = randomId("key");
    const secret = `${API_KEY_PREFIX}${randomToken(32)}`;
    const keyPrefix = `${secret.slice(0, 14)}…`;
    const keyHash = sha256Hex(secret);
    const now = Date.now();
    const expiresAt =
      input.expiresInDays && input.expiresInDays > 0
        ? now + input.expiresInDays * 24 * 60 * 60 * 1000
        : null;

    const created = db.transaction((tx) => {
      tx.insert(apiKeys)
        .values({
          id,
          name: input.name,
          keyPrefix,
          keyHash,
          userId: user.id,
          scope: effectiveScopes.join(" "),
          allowedServerIdsJson: JSON.stringify(uniqueServerIds),
          allowedModulesJson: JSON.stringify(uniqueModules),
          endpointSlug: rawEndpointSlug,
          readonlyOnly,
          expiresAt,
          revokedAt: null,
          lastUsedAt: null,
          createdAt: now,
        })
        .run();

      return tx.select().from(apiKeys).where(eq(apiKeys.id, id)).get()!;
    });

    const record: ApiKeyRecord = {
      id: created.id,
      name: created.name,
      keyPrefix: created.keyPrefix,
      userId: created.userId,
      userName: user.name,
      userEmail: user.email,
      scopes: effectiveScopes,
      allowedServerIds: uniqueServerIds,
      allowedModules: uniqueModules,
      endpointSlug: created.endpointSlug,
      readonlyOnly: created.readonlyOnly,
      expiresAt: created.expiresAt,
      revokedAt: created.revokedAt,
      lastUsedAt: created.lastUsedAt,
      createdAt: created.createdAt,
    };

    sseManager.sendToUserAndAdmins(record.userId, SseEventType.API_KEY_UPDATED, {
      id: record.id,
      action: "created",
    });

    return { apiKey: record, secret };
  }

  static verifyApiKey(rawKey: string): VerifiedMcpToken {
    if (!ApiKeysService.isApiKey(rawKey)) {
      throw new UnauthorizedError("Invalid MCP API key format");
    }

    const now = Date.now();
    const row = db
      .select()
      .from(apiKeys)
      .where(eq(apiKeys.keyHash, sha256Hex(rawKey)))
      .get();

    if (
      !row ||
      row.revokedAt !== null ||
      (row.expiresAt !== null && row.expiresAt < now)
    ) {
      throw new UnauthorizedError("Invalid, revoked, or expired MCP API key");
    }

    const user = db
      .select()
      .from(users)
      .where(eq(users.id, row.userId))
      .get();

    db.update(apiKeys)
      .set({ lastUsedAt: now })
      .where(eq(apiKeys.id, row.id))
      .run();

    let boundResource: string | null = null;
    if (row.endpointSlug) {
      if (row.endpointSlug === "mcp") {
        boundResource = `${CONFIG.PUBLIC_URL}/mcp`;
      } else if (row.endpointSlug === "mcp-readonly") {
        boundResource = `${CONFIG.PUBLIC_URL}/mcp-readonly`;
      } else {
        boundResource = `${CONFIG.PUBLIC_URL}/mcp/${row.endpointSlug}`;
      }
    } else if (row.readonlyOnly) {
      boundResource = `${CONFIG.PUBLIC_URL}/mcp-readonly`;
    }

    return {
      authType: McpAuthType.API_KEY,
      tokenId: row.id,
      clientId: row.id,
      clientName: `API Key: ${row.name}`,
      userId: row.userId,
      userName: user?.name ?? "Unknown User",
      userEmail: user?.email ?? null,
      scopes: parseScopes(row.scope),
      allowedServerIds: safeJsonParse<string[]>(row.allowedServerIdsJson, []),
      allowedModules: safeJsonParse<string[]>(row.allowedModulesJson, []),
      resource: boundResource,
      expiresAt: row.expiresAt ?? Number.MAX_SAFE_INTEGER,
    };
  }

  static list(user: UserProfile): ApiKeyRecord[] {
    const rows =
      user.role === UserRole.ADMIN
        ? db.select().from(apiKeys).orderBy(desc(apiKeys.createdAt)).all()
        : db
            .select()
            .from(apiKeys)
            .where(eq(apiKeys.userId, user.id))
            .orderBy(desc(apiKeys.createdAt))
            .all();

    const userMap = new Map(
      db
        .select()
        .from(users)
        .all()
        .map((u) => [u.id, u]),
    );

    return rows.map((row) => {
      const owner = userMap.get(row.userId);
      return {
        id: row.id,
        name: row.name,
        keyPrefix: row.keyPrefix,
        userId: row.userId,
        userName: owner?.name ?? "Unknown",
        userEmail: owner?.email ?? null,
        scopes: parseScopes(row.scope),
        allowedServerIds: safeJsonParse<string[]>(row.allowedServerIdsJson, []),
        allowedModules: safeJsonParse<string[]>(row.allowedModulesJson, []),
        endpointSlug: row.endpointSlug,
        readonlyOnly: row.readonlyOnly,
        expiresAt: row.expiresAt,
        revokedAt: row.revokedAt,
        lastUsedAt: row.lastUsedAt,
        createdAt: row.createdAt,
      };
    });
  }

  static revoke(id: string, user: UserProfile): void {
    const existing = db.select().from(apiKeys).where(eq(apiKeys.id, id)).get();
    if (!existing) {
      throw new NotFoundError("API key not found");
    }
    if (user.role !== UserRole.ADMIN && existing.userId !== user.id) {
      throw new ForbiddenError("You can only revoke your own API keys");
    }

    db.update(apiKeys)
      .set({ revokedAt: Date.now() })
      .where(eq(apiKeys.id, id))
      .run();

    sseManager.sendToUserAndAdmins(
      existing.userId,
      SseEventType.API_KEY_UPDATED,
      {
        id,
        action: "revoked",
      },
    );
  }

  static remove(id: string, user: UserProfile): void {
    const existing = db.select().from(apiKeys).where(eq(apiKeys.id, id)).get();
    if (!existing) {
      throw new NotFoundError("API key not found");
    }
    if (user.role !== UserRole.ADMIN && existing.userId !== user.id) {
      throw new ForbiddenError("You can only delete your own API keys");
    }

    db.delete(apiKeys).where(eq(apiKeys.id, id)).run();

    sseManager.sendToUserAndAdmins(
      existing.userId,
      SseEventType.API_KEY_UPDATED,
      {
        id,
        action: "deleted",
      },
    );
  }

  static getCounts(): { active: number; total: number } {
    const now = Date.now();
    const rows = db
      .select({ revokedAt: apiKeys.revokedAt, expiresAt: apiKeys.expiresAt })
      .from(apiKeys)
      .all();
    const active = rows.filter(
      (r) =>
        r.revokedAt === null && (r.expiresAt === null || r.expiresAt > now),
    ).length;
    return { active, total: rows.length };
  }

  static listExpiringWithin(
    windowMs: number,
    user?: UserProfile,
  ): Array<{ id: string; name: string; expiresAt: number; createdAt: number }> {
    const now = Date.now();
    const cutoff = now + windowMs;
    const rows =
      user && user.role !== UserRole.ADMIN
        ? db
            .select({
              id: apiKeys.id,
              name: apiKeys.name,
              expiresAt: apiKeys.expiresAt,
              revokedAt: apiKeys.revokedAt,
              createdAt: apiKeys.createdAt,
            })
            .from(apiKeys)
            .where(eq(apiKeys.userId, user.id))
            .all()
        : db
            .select({
              id: apiKeys.id,
              name: apiKeys.name,
              expiresAt: apiKeys.expiresAt,
              revokedAt: apiKeys.revokedAt,
              createdAt: apiKeys.createdAt,
            })
            .from(apiKeys)
            .all();

    return rows
      .filter(
        (r): r is typeof r & { expiresAt: number } =>
          r.revokedAt === null &&
          r.expiresAt !== null &&
          r.expiresAt > now &&
          r.expiresAt <= cutoff,
      )
      .sort((a, b) => a.expiresAt - b.expiresAt)
      .map(({ id, name, expiresAt, createdAt }) => ({
        id,
        name,
        expiresAt,
        createdAt,
      }));
  }
}
