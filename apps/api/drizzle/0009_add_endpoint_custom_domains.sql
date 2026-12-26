ALTER TABLE `oauth_auth_codes` ADD `issuer_origin` text;--> statement-breakpoint
ALTER TABLE `oauth_consent_requests` ADD `issuer_origin` text;--> statement-breakpoint
ALTER TABLE `mcp_endpoints` ADD `custom_domains_json` text DEFAULT '[]' NOT NULL;