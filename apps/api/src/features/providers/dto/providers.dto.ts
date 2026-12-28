import { z } from "zod";
import {
  MCP_SCOPES,
  TOOL_PREFIX_MODES,
  ToolPrefixMode,
  UPSTREAM_AUTH_TYPES,
  UPSTREAM_TRANSPORTS,
  UpstreamAuthType,
  UpstreamTransport,
} from "@repo/contracts";

const SLUG_RE = /^[a-z0-9][a-z0-9_-]*$/;

export const upstreamOAuthConfigSchema = z.object({
  issuerUrl: z.string().trim().max(2048).nullable().optional(),
  authorizationUrl: z.string().trim().max(2048).nullable().optional(),
  tokenUrl: z.string().trim().max(2048).nullable().optional(),
  registrationUrl: z.string().trim().max(2048).nullable().optional(),
  clientId: z.string().trim().max(512).nullable().optional(),
  clientSecret: z.string().max(8192).nullable().optional(),
  scopes: z.string().trim().max(1024).nullable().optional(),
  audience: z.string().trim().max(512).nullable().optional(),
  clearClientSecret: z.boolean().optional(),
});

export const createUpstreamProviderSchema = z
  .object({
    slug: z
      .string()
      .trim()
      .toLowerCase()
      .min(2, "Slug must be at least 2 characters")
      .max(48)
      .regex(
        SLUG_RE,
        "Slug must start with a letter/digit and contain only a-z, 0-9, -, _",
      ),
    name: z.string().trim().min(1, "Name is required").max(100),
    description: z.string().trim().max(500).optional().default(""),
    transport: z.enum(UPSTREAM_TRANSPORTS),
    enabled: z.boolean().optional().default(true),
    url: z.string().trim().max(2048).optional(),
    authType: z.enum(UPSTREAM_AUTH_TYPES).optional().default(UpstreamAuthType.NONE),
    authHeaderName: z.string().trim().max(128).optional(),
    authSecret: z.string().max(8192).optional(),
    customHeaders: z.record(z.string(), z.string()).optional(),
    oauth: upstreamOAuthConfigSchema.optional(),
    allowPrivateNetwork: z.boolean().optional().default(false),
    timeoutMs: z.number().int().min(1000).max(300_000).optional(),
    command: z.string().trim().max(512).optional(),
    args: z.array(z.string().max(2048)).max(64).optional().default([]),
    cwd: z.string().trim().max(1024).optional(),
    env: z.record(z.string(), z.string()).optional(),
    idleTimeoutMs: z.number().int().min(5000).max(3_600_000).optional(),
    prefixMode: z.enum(TOOL_PREFIX_MODES).optional().default(ToolPrefixMode.AUTO),
    toolPrefix: z
      .string()
      .trim()
      .toLowerCase()
      .regex(SLUG_RE, "Tool prefix must contain only a-z, 0-9, -, _")
      .max(32)
      .optional(),
    autoEnableNewTools: z.boolean().optional().default(true),
  })
  .superRefine((val, ctx) => {
    if (val.transport === UpstreamTransport.STDIO) {
      if (!val.command || val.command.trim().length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["command"],
          message: "Command is required for stdio providers",
        });
      }
    } else {
      if (!val.url || val.url.trim().length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["url"],
          message: "URL is required for HTTP/SSE providers",
        });
      }
      if (
        val.authType === UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS &&
        (!val.oauth?.clientId || val.oauth.clientId.trim().length === 0)
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["oauth", "clientId"],
          message:
            "Client ID is required for OAuth 2.1 client credentials providers",
        });
      }
    }
  });

export const updateUpstreamProviderSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  description: z.string().trim().max(500).optional(),
  transport: z.enum(UPSTREAM_TRANSPORTS).optional(),
  enabled: z.boolean().optional(),
  url: z.string().trim().max(2048).optional(),
  authType: z.enum(UPSTREAM_AUTH_TYPES).optional(),
  authHeaderName: z.string().trim().max(128).nullable().optional(),
  authSecret: z.string().max(8192).optional(),
  customHeaders: z.record(z.string(), z.string()).optional(),
  oauth: upstreamOAuthConfigSchema.optional(),
  clearSecretConfig: z.boolean().optional(),
  allowPrivateNetwork: z.boolean().optional(),
  timeoutMs: z.number().int().min(1000).max(300_000).optional(),
  command: z.string().trim().max(512).optional(),
  args: z.array(z.string().max(2048)).max(64).optional(),
  cwd: z.string().trim().max(1024).nullable().optional(),
  env: z.record(z.string(), z.string()).optional(),
  clearEnv: z.boolean().optional(),
  idleTimeoutMs: z.number().int().min(5000).max(3_600_000).optional(),
  prefixMode: z.enum(TOOL_PREFIX_MODES).optional(),
  toolPrefix: z
    .string()
    .trim()
    .toLowerCase()
    .regex(SLUG_RE, "Tool prefix must contain only a-z, 0-9, -, _")
    .max(32)
    .optional(),
  autoEnableNewTools: z.boolean().optional(),
});

export const updateProviderToolPoliciesSchema = z.object({
  policies: z.record(
    z.string().min(1),
    z.object({
      enabled: z.boolean(),
      requiredScope: z.enum(MCP_SCOPES),
      readonlyAllowed: z.boolean(),
    }),
  ),
});

export const approveProviderToolsSchema = z
  .object({
    toolNames: z.array(z.string().min(1)).optional(),
    approveAll: z.boolean().optional(),
    enable: z.boolean().optional().default(true),
  })
  .refine(
    (val) =>
      Boolean(val.approveAll) ||
      Boolean(val.toolNames && val.toolNames.length > 0),
    { message: "Specify toolNames or set approveAll: true" },
  );

export type CreateUpstreamProviderDto = z.infer<
  typeof createUpstreamProviderSchema
>;
export type UpdateUpstreamProviderDto = z.infer<
  typeof updateUpstreamProviderSchema
>;
export type UpdateProviderToolPoliciesDto = z.infer<
  typeof updateProviderToolPoliciesSchema
>;
export type ApproveProviderToolsDto = z.infer<
  typeof approveProviderToolsSchema
>;
