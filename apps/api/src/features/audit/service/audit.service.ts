import { and, count, desc, eq, gte, like, lt, lte, or } from "drizzle-orm";
import {
  AuditAuthType,
  AuditCategory,
  AuditStatus,
  SseEventType,
  type AuditLogEntry,
  type AuditLogListResponse,
  type AuditStats,
  type UserProfile,
} from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import { CONFIG } from "../../../common/config/index.js";
import { randomId } from "../../../common/crypto/index.js";
import { getRequestContext } from "../../../common/middleware/request-context.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import { users } from "../../auth/schema/auth.schema.js";
import { auditLogs } from "../schema/audit.schema.js";
import type { AuditExportInput, AuditQueryInput } from "../dto/audit.dto.js";

const SENSITIVE_KEY_RE =
  /(password|passphrase|secret|token|credential|private.?key|api.?key|authorization|cookie|client_assertion|authsecret)/i;

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /pmcp_k_[A-Za-z0-9_-]{8,}/g,
  /amcp_(?:at|rt)_[A-Za-z0-9_-]{8,}/g,
  /mcp_sec_[A-Za-z0-9_-]{8,}/g,
  /-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----/g,
  /Bearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi,
];

export function redactSecretStrings(text: string): string {
  let out = text;
  for (const re of SECRET_VALUE_PATTERNS) {
    out = out.replace(re, "[REDACTED]");
  }
  return out;
}

export function redactSensitiveValue(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[MAX_DEPTH]";
  if (value === null || value === undefined) return value;

  if (typeof value === "string") {
    return redactSecretStrings(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k) && typeof v !== "boolean") {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactSensitiveValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function toAuditEntry(row: typeof auditLogs.$inferSelect): AuditLogEntry {
  return {
    id: row.id,
    category: row.category,
    action: row.action,
    authType: row.authType,
    userId: row.userId,
    userName: row.userName,
    clientId: row.clientId,
    clientName: row.clientName,
    tokenId: row.tokenId,
    serverId: row.serverId,
    serverName: row.serverName,
    endpointSlug: row.endpointSlug,
    providerId: row.providerId,
    targetType: row.targetType,
    targetId: row.targetId,
    toolName: row.toolName,
    argsJson: row.argsJson,
    outputPreview: row.outputPreview,
    status: row.status,
    errorMessage: row.errorMessage,
    ipAddress: row.ipAddress,
    userAgent: row.userAgent,
    requestId: row.requestId,
    durationMs: row.durationMs,
    createdAt: row.createdAt,
  };
}

function escapeCsvCell(raw: string | number | null | undefined): string {
  if (raw === null || raw === undefined) return "";
  let str = String(raw);
  // Neutralize spreadsheet formula injection
  if (/^[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

let lastPruneAt = 0;
const PRUNE_INTERVAL_MS = 60 * 60 * 1000;

export interface RecordAuditParams {
  category?: AuditCategory;
  action?: string;
  authType?: AuditAuthType;
  userId?: string | null;
  userName?: string | null;
  clientId?: string | null;
  clientName?: string | null;
  tokenId?: string | null;
  serverId?: string | null;
  serverName?: string | null;
  endpointSlug?: string | null;
  providerId?: string | null;
  targetType?: string | null;
  targetId?: string | null;
  toolName: string;
  args?: Record<string, unknown>;
  outputPreview?: string | null;
  status: AuditStatus;
  errorMessage?: string | null;
  ipAddress?: string | null;
  userAgent?: string | null;
  requestId?: string | null;
  durationMs?: number;
}

export class AuditService {
  static pruneOldLogs(force = false): number {
    const retentionDays = CONFIG.AUDIT_RETENTION_DAYS;
    if (!retentionDays || retentionDays <= 0) return 0;

    const now = Date.now();
    if (!force && now - lastPruneAt < PRUNE_INTERVAL_MS) return 0;
    lastPruneAt = now;

    const cutoff = now - retentionDays * 24 * 60 * 60 * 1000;
    const res = db
      .delete(auditLogs)
      .where(lt(auditLogs.createdAt, cutoff))
      .run();
    return res.changes;
  }

  static record(params: RecordAuditParams): AuditLogEntry {
    const reqCtx = getRequestContext();
    const id = randomId("aud");
    const createdAt = Date.now();

    const redactedArgs = redactSensitiveValue(params.args ?? {});
    let argsJson = JSON.stringify(redactedArgs);
    if (argsJson.length > 8000) {
      argsJson = `${argsJson.slice(0, 8000)}...[truncated]`;
    }

    const rawPreview = params.outputPreview
      ? redactSecretStrings(params.outputPreview)
      : null;
    const preview =
      rawPreview && rawPreview.length > 2000
        ? `${rawPreview.slice(0, 2000)}\n...[truncated]`
        : rawPreview;

    const redactedError = params.errorMessage
      ? redactSecretStrings(params.errorMessage).slice(0, 1000)
      : null;

    let resolvedUserName = params.userName ?? null;
    if (!resolvedUserName && params.userId) {
      const userRow = db
        .select({ name: users.name })
        .from(users)
        .where(eq(users.id, params.userId))
        .get();
      resolvedUserName = userRow?.name ?? null;
    }

    db.insert(auditLogs)
      .values({
        id,
        category: params.category ?? AuditCategory.TOOL_CALL,
        action: params.action ?? "tool.call",
        authType: params.authType ?? AuditAuthType.ANONYMOUS,
        userId: params.userId ?? null,
        userName: resolvedUserName,
        clientId: params.clientId ?? null,
        clientName: params.clientName ?? null,
        tokenId: params.tokenId ?? null,
        serverId: params.serverId ?? null,
        serverName: params.serverName ?? null,
        endpointSlug: params.endpointSlug ?? null,
        providerId: params.providerId ?? null,
        targetType: params.targetType ?? null,
        targetId: params.targetId ?? null,
        toolName: params.toolName,
        argsJson,
        outputPreview: preview,
        status: params.status,
        errorMessage: redactedError,
        ipAddress: params.ipAddress ?? reqCtx?.ipAddress ?? null,
        userAgent: params.userAgent ?? reqCtx?.userAgent ?? null,
        requestId: params.requestId ?? reqCtx?.requestId ?? null,
        durationMs: params.durationMs ?? 0,
        createdAt,
      })
      .run();

    // Periodic retention cleanup
    AuditService.pruneOldLogs(false);

    const entry = toAuditEntry(
      db.select().from(auditLogs).where(eq(auditLogs.id, id)).get()!,
    );
    sseManager.broadcast(SseEventType.AUDIT_LOG_CREATED, entry);
    return entry;
  }

  static recordAuthEvent(params: {
    action: string;
    authType?: AuditAuthType;
    status: AuditStatus;
    userId?: string | null;
    userName?: string | null;
    clientId?: string | null;
    clientName?: string | null;
    tokenId?: string | null;
    endpointSlug?: string | null;
    targetType?: string | null;
    targetId?: string | null;
    details?: Record<string, unknown>;
    errorMessage?: string | null;
  }): AuditLogEntry {
    return AuditService.record({
      category: AuditCategory.AUTH_ACCESS,
      action: params.action,
      authType: params.authType ?? AuditAuthType.ANONYMOUS,
      userId: params.userId,
      userName: params.userName,
      clientId: params.clientId,
      clientName: params.clientName,
      tokenId: params.tokenId,
      endpointSlug: params.endpointSlug,
      targetType: params.targetType ?? "auth",
      targetId: params.targetId ?? null,
      toolName: params.action,
      args: params.details,
      status: params.status,
      errorMessage: params.errorMessage,
      durationMs: 0,
    });
  }

  static recordAdminMutation(params: {
    actor: UserProfile | undefined;
    action: string;
    targetType: string;
    targetId?: string | null;
    endpointSlug?: string | null;
    providerId?: string | null;
    serverId?: string | null;
    serverName?: string | null;
    details?: Record<string, unknown>;
    status?: AuditStatus;
    errorMessage?: string | null;
    durationMs?: number;
  }): AuditLogEntry {
    return AuditService.record({
      category: AuditCategory.ADMIN_MUTATION,
      action: params.action,
      authType: AuditAuthType.SESSION,
      userId: params.actor?.id ?? null,
      userName: params.actor?.name ?? null,
      clientId: "dashboard",
      clientName: "Web Dashboard",
      endpointSlug: params.endpointSlug,
      providerId: params.providerId,
      serverId: params.serverId,
      serverName: params.serverName,
      targetType: params.targetType,
      targetId: params.targetId ?? null,
      toolName: params.action,
      args: params.details,
      status: params.status ?? AuditStatus.SUCCESS,
      errorMessage: params.errorMessage,
      durationMs: params.durationMs ?? 0,
    });
  }

  private static buildConditions(query: AuditQueryInput) {
    const conditions = [];
    if (query.category) conditions.push(eq(auditLogs.category, query.category));
    if (query.action) conditions.push(eq(auditLogs.action, query.action));
    if (query.authType) conditions.push(eq(auditLogs.authType, query.authType));
    if (query.serverId) conditions.push(eq(auditLogs.serverId, query.serverId));
    if (query.endpointSlug)
      conditions.push(eq(auditLogs.endpointSlug, query.endpointSlug));
    if (query.providerId)
      conditions.push(eq(auditLogs.providerId, query.providerId));
    if (query.status) conditions.push(eq(auditLogs.status, query.status));
    if (query.toolName) conditions.push(eq(auditLogs.toolName, query.toolName));
    if (query.ipAddress)
      conditions.push(eq(auditLogs.ipAddress, query.ipAddress));
    if (query.from) conditions.push(gte(auditLogs.createdAt, query.from));
    if (query.to) conditions.push(lte(auditLogs.createdAt, query.to));

    if (query.search && query.search.trim()) {
      const pattern = `%${query.search.trim()}%`;
      conditions.push(
        or(
          like(auditLogs.toolName, pattern),
          like(auditLogs.action, pattern),
          like(auditLogs.userName, pattern),
          like(auditLogs.clientName, pattern),
          like(auditLogs.ipAddress, pattern),
          like(auditLogs.userAgent, pattern),
          like(auditLogs.targetId, pattern),
          like(auditLogs.errorMessage, pattern),
          like(auditLogs.argsJson, pattern),
        ),
      );
    }

    return conditions.length > 0 ? and(...conditions) : undefined;
  }

  static list(query: AuditQueryInput): AuditLogListResponse {
    const whereClause = AuditService.buildConditions(query);
    const total =
      db
        .select({ total: count() })
        .from(auditLogs)
        .where(whereClause)
        .get()?.total ?? 0;

    const rows = db
      .select()
      .from(auditLogs)
      .where(whereClause)
      .orderBy(desc(auditLogs.createdAt))
      .limit(query.limit)
      .offset(query.offset)
      .all();

    return {
      items: rows.map(toAuditEntry),
      total,
      limit: query.limit,
      offset: query.offset,
    };
  }

  static exportLogs(query: AuditExportInput): {
    contentType: string;
    filename: string;
    body: string;
  } {
    const whereClause = AuditService.buildConditions(query);
    const rows = db
      .select()
      .from(auditLogs)
      .where(whereClause)
      .orderBy(desc(auditLogs.createdAt))
      .limit(query.limit)
      .offset(query.offset)
      .all()
      .map(toAuditEntry);

    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);

    if (query.format === "csv") {
      const headers = [
        "id",
        "timestamp_iso",
        "category",
        "action",
        "status",
        "auth_type",
        "user_name",
        "client_name",
        "endpoint_slug",
        "provider_id",
        "target_type",
        "target_id",
        "tool_name",
        "ip_address",
        "user_agent",
        "request_id",
        "duration_ms",
        "error_message",
        "args_json",
      ];
      const lines = [headers.join(",")];
      for (const row of rows) {
        lines.push(
          [
            row.id,
            new Date(row.createdAt).toISOString(),
            row.category,
            row.action,
            row.status,
            row.authType,
            row.userName,
            row.clientName,
            row.endpointSlug,
            row.providerId,
            row.targetType,
            row.targetId,
            row.toolName,
            row.ipAddress,
            row.userAgent,
            row.requestId,
            row.durationMs,
            row.errorMessage,
            row.argsJson,
          ]
            .map(escapeCsvCell)
            .join(","),
        );
      }
      return {
        contentType: "text/csv; charset=utf-8",
        filename: `privatemcp-audit-${stamp}.csv`,
        body: lines.join("\n"),
      };
    }

    return {
      contentType: "application/json; charset=utf-8",
      filename: `privatemcp-audit-${stamp}.json`,
      body: JSON.stringify(
        {
          exportedAt: new Date().toISOString(),
          count: rows.length,
          items: rows,
        },
        null,
        2,
      ),
    };
  }

  static stats(): AuditStats {
    const since24h = Date.now() - 24 * 60 * 60 * 1000;
    const total = db.select({ c: count() }).from(auditLogs).get()?.c ?? 0;
    const success =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(eq(auditLogs.status, AuditStatus.SUCCESS))
        .get()?.c ?? 0;
    const error =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(eq(auditLogs.status, AuditStatus.ERROR))
        .get()?.c ?? 0;
    const denied =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(eq(auditLogs.status, AuditStatus.DENIED))
        .get()?.c ?? 0;
    const last24h =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(gte(auditLogs.createdAt, since24h))
        .get()?.c ?? 0;
    const toolCalls =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(eq(auditLogs.category, AuditCategory.TOOL_CALL))
        .get()?.c ?? 0;
    const authEvents =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(eq(auditLogs.category, AuditCategory.AUTH_ACCESS))
        .get()?.c ?? 0;
    const adminMutations =
      db
        .select({ c: count() })
        .from(auditLogs)
        .where(eq(auditLogs.category, AuditCategory.ADMIN_MUTATION))
        .get()?.c ?? 0;

    return {
      total,
      success,
      error,
      denied,
      last24h,
      toolCalls,
      authEvents,
      adminMutations,
    };
  }
}
