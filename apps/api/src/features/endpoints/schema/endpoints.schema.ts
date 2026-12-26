import { sqliteTable, text, integer, index } from "drizzle-orm/sqlite-core";
import {
  ENDPOINT_TOOL_FILTER_MODES,
  EndpointToolFilterMode,
} from "@repo/contracts";

export const mcpEndpoints = sqliteTable(
  "mcp_endpoints",
  {
    id: text("id").primaryKey(),
    slug: text("slug").notNull().unique(),
    name: text("name").notNull(),
    description: text("description").notNull().default(""),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    readonlyOnly: integer("readonly_only", { mode: "boolean" })
      .notNull()
      .default(false),
    providerIdsJson: text("provider_ids_json").notNull().default("[]"),
    toolFilterMode: text("tool_filter_mode", {
      enum: ENDPOINT_TOOL_FILTER_MODES,
    })
      .notNull()
      .default(EndpointToolFilterMode.ALL),
    toolListJson: text("tool_list_json").notNull().default("[]"),
    customDomainsJson: text("custom_domains_json").notNull().default("[]"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("mcp_endpoints_enabled_idx").on(table.enabled),
  ],
);
