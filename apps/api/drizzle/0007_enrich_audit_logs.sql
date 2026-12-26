ALTER TABLE `audit_logs` ADD `category` text DEFAULT 'tool_call' NOT NULL;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `action` text DEFAULT 'tool.call' NOT NULL;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `auth_type` text DEFAULT 'anonymous' NOT NULL;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `target_type` text;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `target_id` text;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `ip_address` text;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `user_agent` text;--> statement-breakpoint
ALTER TABLE `audit_logs` ADD `request_id` text;--> statement-breakpoint
CREATE INDEX `audit_logs_category_idx` ON `audit_logs` (`category`);--> statement-breakpoint
CREATE INDEX `audit_logs_action_idx` ON `audit_logs` (`action`);--> statement-breakpoint
CREATE INDEX `audit_logs_ip_address_idx` ON `audit_logs` (`ip_address`);