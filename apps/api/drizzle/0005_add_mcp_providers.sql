CREATE TABLE `mcp_providers` (
	`id` text PRIMARY KEY NOT NULL,
	`slug` text NOT NULL,
	`name` text NOT NULL,
	`description` text DEFAULT '' NOT NULL,
	`kind` text DEFAULT 'upstream_http' NOT NULL,
	`transport` text DEFAULT 'streamable_http' NOT NULL,
	`enabled` integer DEFAULT true NOT NULL,
	`url` text,
	`auth_type` text DEFAULT 'none' NOT NULL,
	`auth_header_name` text,
	`encrypted_auth_json` text,
	`allow_private_network` integer DEFAULT false NOT NULL,
	`timeout_ms` integer DEFAULT 30000 NOT NULL,
	`command` text,
	`args_json` text DEFAULT '[]' NOT NULL,
	`cwd` text,
	`encrypted_env_json` text,
	`env_keys_json` text DEFAULT '[]' NOT NULL,
	`idle_timeout_ms` integer DEFAULT 300000 NOT NULL,
	`prefix_mode` text DEFAULT 'auto' NOT NULL,
	`tool_prefix` text NOT NULL,
	`cached_tools_json` text DEFAULT '[]' NOT NULL,
	`tool_policies_json` text DEFAULT '{}' NOT NULL,
	`status` text DEFAULT 'unknown' NOT NULL,
	`last_error` text,
	`last_synced_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `mcp_providers_slug_unique` ON `mcp_providers` (`slug`);--> statement-breakpoint
CREATE INDEX `mcp_providers_enabled_idx` ON `mcp_providers` (`enabled`);--> statement-breakpoint
CREATE INDEX `mcp_providers_kind_idx` ON `mcp_providers` (`kind`);