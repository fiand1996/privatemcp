CREATE TABLE `upstream_oauth_states` (
	`state_hash` text PRIMARY KEY NOT NULL,
	`provider_id` text NOT NULL,
	`user_id` text NOT NULL,
	`user_name` text NOT NULL,
	`encrypted_code_verifier` text NOT NULL,
	`redirect_uri` text NOT NULL,
	`resource` text NOT NULL,
	`token_url` text NOT NULL,
	`client_id` text NOT NULL,
	`encrypted_client_secret` text,
	`token_endpoint_auth_method` text NOT NULL,
	`scopes` text,
	`expires_at` integer NOT NULL,
	`used_at` integer,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `upstream_oauth_states_provider_idx` ON `upstream_oauth_states` (`provider_id`);--> statement-breakpoint
CREATE INDEX `upstream_oauth_states_expires_idx` ON `upstream_oauth_states` (`expires_at`);--> statement-breakpoint
ALTER TABLE `mcp_providers` ADD `oauth_meta_json` text;