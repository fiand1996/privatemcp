import { z } from "zod";
import { ServerAuthType, ServerDriver } from "@repo/contracts";

export const createServerSchema = z.object({
  name: z.string().min(1).max(80),
  description: z.string().max(300).optional(),
  driver: z.nativeEnum(ServerDriver),
  host: z.string().max(255).optional(),
  port: z.coerce.number().int().min(1).max(65535).optional(),
  username: z.string().max(100).optional(),
  authType: z.nativeEnum(ServerAuthType).default(ServerAuthType.NONE),
  credential: z.string().optional(),
  passphrase: z.string().optional(),
  hostKeyFingerprint: z.string().max(128).nullish(),
  guardrailsEnabled: z.boolean().default(true),
  allowedPaths: z.array(z.string().max(500)).default([]),
  blockedPaths: z.array(z.string().max(500)).optional(),
  blockedCommands: z.array(z.string().max(300)).default([]),
  tags: z.array(z.string().max(40)).default([]),
  enabled: z.boolean().default(true),
});

export const updateServerSchema = z.object({
  name: z.string().min(1).max(80).optional(),
  description: z.string().max(300).optional(),
  host: z.string().max(255).optional(),
  port: z.coerce.number().int().min(1).max(65535).optional(),
  username: z.string().max(100).optional(),
  authType: z.nativeEnum(ServerAuthType).optional(),
  credential: z.string().optional(),
  passphrase: z.string().optional(),
  hostKeyFingerprint: z.string().max(128).nullish(),
  guardrailsEnabled: z.boolean().optional(),
  allowedPaths: z.array(z.string().max(500)).optional(),
  blockedPaths: z.array(z.string().max(500)).optional(),
  blockedCommands: z.array(z.string().max(300)).optional(),
  tags: z.array(z.string().max(40)).optional(),
  enabled: z.boolean().optional(),
});

export type CreateServerDto = z.infer<typeof createServerSchema>;
export type UpdateServerDto = z.infer<typeof updateServerSchema>;
