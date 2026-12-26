CREATE TABLE `file_revisions` (
	`id` text PRIMARY KEY NOT NULL,
	`server_id` text NOT NULL,
	`path` text NOT NULL,
	`previous_content` text NOT NULL,
	`bytes_before` integer NOT NULL,
	`operation` text NOT NULL,
	`user_id` text,
	`user_name` text,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `file_revisions_server_path_idx` ON `file_revisions` (`server_id`,`path`);--> statement-breakpoint
CREATE INDEX `file_revisions_created_at_idx` ON `file_revisions` (`created_at`);--> statement-breakpoint
ALTER TABLE `servers` ADD `guardrails_enabled` integer DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE `servers` ADD `allowed_paths_json` text DEFAULT '[]' NOT NULL;--> statement-breakpoint
ALTER TABLE `servers` ADD `blocked_paths_json` text DEFAULT '["/etc/shadow","/etc/gshadow","/.ssh/id_","/.ssh/authorized_keys"]' NOT NULL;--> statement-breakpoint
ALTER TABLE `servers` ADD `blocked_commands_json` text DEFAULT '[]' NOT NULL;