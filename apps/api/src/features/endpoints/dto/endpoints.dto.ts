import { z } from "zod";
import {
  ENDPOINT_TOOL_FILTER_MODES,
  EndpointToolFilterMode,
} from "@repo/contracts";

const SLUG_RE = /^[a-z0-9][a-z0-9_-]*$/;
const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export const RESERVED_ENDPOINT_SLUGS = new Set([
  "mcp",
  "mcp-readonly",
  "readonly",
  "api",
  "oauth",
  "well-known",
  "health",
  "endpoints",
  "providers",
]);

export function normalizeCustomDomain(raw: string): string {
  let cleaned = raw.trim().toLowerCase();
  if (cleaned.startsWith("http://") || cleaned.startsWith("https://")) {
    try {
      cleaned = new URL(cleaned).hostname.toLowerCase();
    } catch {
      // fall through to validation error below
    }
  } else {
    // Strip accidental path or port
    cleaned = cleaned.split("/")[0]?.split(":")[0] ?? "";
  }
  return cleaned.replace(/\.+$/, "");
}

const customDomainItemSchema = z
  .string()
  .transform(normalizeCustomDomain)
  .refine(
    (val) => val.length >= 4 && val.length <= 253 && HOSTNAME_RE.test(val),
    {
      message:
        "Custom domain must be a valid hostname (e.g. ops-mcp.example.com)",
    },
  );

const customDomainsSchema = z
  .array(customDomainItemSchema)
  .max(10, "Maximum 10 custom domains per endpoint")
  .transform((arr) => Array.from(new Set(arr)));

export const createEndpointSchema = z.object({
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .min(2, "Slug must be at least 2 characters")
    .max(48, "Slug must be at most 48 characters")
    .regex(
      SLUG_RE,
      "Slug must start with a letter/digit and contain only a-z, 0-9, -, _",
    )
    .refine((val) => !RESERVED_ENDPOINT_SLUGS.has(val), {
      message: "This endpoint slug is reserved",
    }),
  name: z.string().trim().min(1, "Name is required").max(100),
  description: z.string().trim().max(500).optional().default(""),
  enabled: z.boolean().optional().default(true),
  readonlyOnly: z.boolean().optional().default(false),
  providerIds: z.array(z.string().trim().min(1)).default([]),
  toolFilterMode: z
    .enum(ENDPOINT_TOOL_FILTER_MODES)
    .optional()
    .default(EndpointToolFilterMode.ALL),
  toolList: z.array(z.string().trim().min(1)).optional().default([]),
  customDomains: customDomainsSchema.optional().default([]),
});

export const updateEndpointSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  description: z.string().trim().max(500).optional(),
  enabled: z.boolean().optional(),
  readonlyOnly: z.boolean().optional(),
  providerIds: z.array(z.string().trim().min(1)).optional(),
  toolFilterMode: z.enum(ENDPOINT_TOOL_FILTER_MODES).optional(),
  toolList: z.array(z.string().trim().min(1)).optional(),
  customDomains: customDomainsSchema.optional(),
});

export type CreateEndpointDto = z.infer<typeof createEndpointSchema>;
export type UpdateEndpointDto = z.infer<typeof updateEndpointSchema>;
