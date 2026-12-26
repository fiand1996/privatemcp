CREATE TABLE `mcp_endpoints` (
	`id` text PRIMARY KEY NOT NULL,
	`slug` text NOT NULL,
	`name` text NOT NULL,
	`description` text DEFAULT '' NOT NULL,
	`enabled` integer DEFAULT true NOT NULL,
	`readonly_only` integer DEFAULT false NOT NULL,
	`provider_ids_json` text DEFAULT '[]' NOT NULL,
	`tool_filter_mode` text DEFAULT 'all' NOT NULL,
	`tool_list_json` text DEFAULT '[]' NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `mcp_endpoints_slug_unique` ON `mcp_endpoints` (`slug`);--> statement-breakpoint
CREATE INDEX `mcp_endpoints_enabled_idx` ON `mcp_endpoints` (`enabled`);--> statement-breakpoint
ALTER TABLE `api_keys` ADD `endpoint_slug` text;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `endpoint_slug` text;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `provider_id` text;--> statement-breakpoint
CREATE INDEX `audit_logs_endpoint_slug_idx` ON `audit_logs` (`endpoint_slug`);--> statement-breakpoint
CREATE INDEX `audit_logs_provider_id_idx` ON `audit_logs` (`provider_id`);