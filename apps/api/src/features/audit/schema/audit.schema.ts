import { sqliteTable, text, integer, index } from "drizzle-orm/sqlite-core";
import {
  AUDIT_AUTH_TYPES,
  AUDIT_CATEGORIES,
  AUDIT_STATUSES,
  AuditAuthType,
  AuditCategory,
  AuditStatus,
} from "@repo/contracts";

export const auditLogs = sqliteTable(
  "audit_logs",
  {
    id: text("id").primaryKey(),
    category: text("category", { enum: AUDIT_CATEGORIES })
      .notNull()
      .default(AuditCategory.TOOL_CALL),
    action: text("action").notNull().default("tool.call"),
    authType: text("auth_type", { enum: AUDIT_AUTH_TYPES })
      .notNull()
      .default(AuditAuthType.ANONYMOUS),
    userId: text("user_id"),
    userName: text("user_name"),
    clientId: text("client_id"),
    clientName: text("client_name"),
    tokenId: text("token_id"),
    serverId: text("server_id"),
    serverName: text("server_name"),
    endpointSlug: text("endpoint_slug"),
    providerId: text("provider_id"),
    targetType: text("target_type"),
    targetId: text("target_id"),
    toolName: text("tool_name").notNull(),
    argsJson: text("args_json").notNull().default("{}"),
    outputPreview: text("output_preview"),
    status: text("status", { enum: AUDIT_STATUSES })
      .notNull()
      .default(AuditStatus.SUCCESS),
    errorMessage: text("error_message"),
    ipAddress: text("ip_address"),
    userAgent: text("user_agent"),
    requestId: text("request_id"),
    durationMs: integer("duration_ms").notNull().default(0),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("audit_logs_created_at_idx").on(table.createdAt),
    index("audit_logs_category_idx").on(table.category),
    index("audit_logs_action_idx").on(table.action),
    index("audit_logs_server_id_idx").on(table.serverId),
    index("audit_logs_endpoint_slug_idx").on(table.endpointSlug),
    index("audit_logs_provider_id_idx").on(table.providerId),
    index("audit_logs_ip_address_idx").on(table.ipAddress),
    index("audit_logs_status_idx").on(table.status),
  ],
);
