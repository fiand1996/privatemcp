import { sqliteTable, text, integer, index } from "drizzle-orm/sqlite-core";

export const apiKeys = sqliteTable(
  "api_keys",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    keyPrefix: text("key_prefix").notNull(),
    keyHash: text("key_hash").notNull().unique(),
    userId: text("user_id").notNull(),
    scope: text("scope").notNull(),
    allowedServerIdsJson: text("allowed_server_ids_json")
      .notNull()
      .default("[]"),
    allowedModulesJson: text("allowed_modules_json").notNull().default("[]"),
    endpointSlug: text("endpoint_slug"),
    readonlyOnly: integer("readonly_only", { mode: "boolean" })
      .notNull()
      .default(false),
    expiresAt: integer("expires_at"),
    revokedAt: integer("revoked_at"),
    lastUsedAt: integer("last_used_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("api_keys_user_id_idx").on(table.userId),
    index("api_keys_revoked_at_idx").on(table.revokedAt),
  ],
);
