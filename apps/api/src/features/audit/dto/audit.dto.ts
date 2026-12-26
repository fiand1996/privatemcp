import { z } from "zod";
import { AuditAuthType, AuditCategory, AuditStatus } from "@repo/contracts";

export const auditQuerySchema = z.object({
  category: z.nativeEnum(AuditCategory).optional(),
  action: z.string().trim().min(1).max(120).optional(),
  authType: z.nativeEnum(AuditAuthType).optional(),
  serverId: z.string().trim().min(1).optional(),
  endpointSlug: z.string().trim().min(1).optional(),
  providerId: z.string().trim().min(1).optional(),
  status: z.nativeEnum(AuditStatus).optional(),
  toolName: z.string().trim().min(1).optional(),
  ipAddress: z.string().trim().min(1).optional(),
  search: z.string().trim().max(200).optional(),
  from: z.coerce.number().int().positive().optional(),
  to: z.coerce.number().int().positive().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export const auditExportSchema = auditQuerySchema.extend({
  format: z.enum(["json", "csv"]).default("json"),
  limit: z.coerce.number().int().min(1).max(5000).default(1000),
});

export type AuditQueryInput = z.infer<typeof auditQuerySchema>;
export type AuditExportInput = z.infer<typeof auditExportSchema>;
