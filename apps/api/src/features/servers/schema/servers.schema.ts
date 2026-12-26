import { sqliteTable, text, integer, index } from "drizzle-orm/sqlite-core";
import {
  SERVER_AUTH_TYPES,
  SERVER_DRIVERS,
  SERVER_STATUSES,
  ServerAuthType,
  ServerStatus,
} from "@repo/contracts";

export const DEFAULT_BLOCKED_PATHS = [
  "/etc/shadow",
  "/etc/gshadow",
  "/.ssh/id_",
  "/.ssh/authorized_keys",
] as const;

export const servers = sqliteTable("servers", {
  id: text("id").primaryKey(),
  name: text("name").notNull().unique(),
  description: text("description"),
  driver: text("driver", { enum: SERVER_DRIVERS }).notNull(),
  host: text("host"),
  port: integer("port"),
  username: text("username"),
  authType: text("auth_type", { enum: SERVER_AUTH_TYPES })
    .notNull()
    .default(ServerAuthType.NONE),
  encryptedCredential: text("encrypted_credential"),
  encryptedPassphrase: text("encrypted_passphrase"),
  hostKeyFingerprint: text("host_key_fingerprint"),
  guardrailsEnabled: integer("guardrails_enabled", { mode: "boolean" })
    .notNull()
    .default(true),
  allowedPathsJson: text("allowed_paths_json").notNull().default("[]"),
  blockedPathsJson: text("blocked_paths_json")
    .notNull()
    .default(JSON.stringify(DEFAULT_BLOCKED_PATHS)),
  blockedCommandsJson: text("blocked_commands_json").notNull().default("[]"),
  tagsJson: text("tags_json").notNull().default("[]"),
  status: text("status", { enum: SERVER_STATUSES })
    .notNull()
    .default(ServerStatus.UNKNOWN),
  lastCheckedAt: integer("last_checked_at"),
  lastError: text("last_error"),
  osInfo: text("os_info"),
  enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

export const fileRevisions = sqliteTable(
  "file_revisions",
  {
    id: text("id").primaryKey(),
    serverId: text("server_id").notNull(),
    path: text("path").notNull(),
    previousContent: text("previous_content").notNull(),
    bytesBefore: integer("bytes_before").notNull(),
    operation: text("operation").notNull(),
    userId: text("user_id"),
    userName: text("user_name"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("file_revisions_server_path_idx").on(table.serverId, table.path),
    index("file_revisions_created_at_idx").on(table.createdAt),
  ],
);
