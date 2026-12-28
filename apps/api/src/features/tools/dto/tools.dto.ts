import { z } from "zod";

export const testToolSchema = z.object({
  moduleId: z.string().trim().min(1, "moduleId is required").max(64),
  toolName: z.string().trim().min(1, "toolName is required").max(128),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
  readonly: z.boolean().optional().default(false),
});

export type TestToolDto = z.infer<typeof testToolSchema>;
