import { z } from "zod";
import { MCP_SCOPES } from "@repo/contracts";

export const createApiKeySchema = z.object({
  name: z.string().trim().min(1, "Key name is required").max(100),
  scopes: z
    .array(z.enum(MCP_SCOPES))
    .min(1, "Select at least one permission scope"),
  allowedServerIds: z.array(z.string().min(1)).default([]),
  allowedModules: z.array(z.string().min(1)).optional().default([]),
  endpointSlug: z.string().trim().toLowerCase().max(48).nullable().optional(),
  readonlyOnly: z.boolean().optional().default(false),
  expiresInDays: z.number().int().min(1).max(3650).nullable().optional(),
});

export type CreateApiKeyDto = z.infer<typeof createApiKeySchema>;
