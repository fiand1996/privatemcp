import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { z } from "zod";
import type {
  EndpointToolFilterMode,
  McpModuleDescriptor,
  McpProviderKind,
  McpScope,
  McpToolDescriptor,
  McpToolRisk,
} from "@repo/contracts";
import type { VerifiedMcpToken } from "../../oauth/service/oauth.service.js";

export interface McpToolContext {
  token: VerifiedMcpToken;
  readonlyEndpoint: boolean;
  moduleId: string;
  hasScope: (scope: McpScope) => boolean;
}

export interface McpToolAuditMeta {
  serverId?: string | null;
  args?: Record<string, unknown>;
}

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export type ToolAnnotationsFactory =
  | McpToolAnnotations
  | ((opts: { readonlyEndpoint: boolean }) => McpToolAnnotations);

export type ToolSchemaFactory<TShape extends z.ZodRawShape> =
  | TShape
  | ((opts: { readonlyEndpoint: boolean }) => TShape);

export interface McpToolDefinition<
  TShape extends z.ZodRawShape = z.ZodRawShape,
> {
  name: string;
  title: string;
  description: string | ((opts: { readonlyEndpoint: boolean }) => string);
  requiredScope:
    | McpScope
    | ((
        args: z.infer<z.ZodObject<NoInfer<TShape>>>,
        ctx: McpToolContext,
      ) => McpScope);
  catalogScope?: McpScope;
  readonlyAvailable: boolean;
  risk: McpToolRisk;
  annotations?: ToolAnnotationsFactory;
  inputSchema: ToolSchemaFactory<TShape>;
  exampleArgs: Record<string, unknown>;
  auditMeta?: (args: z.infer<z.ZodObject<NoInfer<TShape>>>) => McpToolAuditMeta;
  handler: (
    args: z.infer<z.ZodObject<NoInfer<TShape>>>,
    ctx: McpToolContext,
  ) => Promise<unknown>;
}

export interface McpPromptDefinition<
  TShape extends z.ZodRawShape = z.ZodRawShape,
> {
  name: string;
  title: string;
  description: string;
  argsSchema: TShape;
  render: (args: z.infer<z.ZodObject<TShape>>) => string;
}

export interface McpTargetAuthorization {
  id: string;
  name: string;
}

export interface McpModuleDefinition {
  id: string;
  name: string;
  description: string;
  version: string;
  kind?: McpProviderKind;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tools: McpToolDefinition<any>[];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  prompts?: McpPromptDefinition<any>[];
  authorizeTarget?: (
    targetId: string,
    ctx: McpToolContext,
  ) => McpTargetAuthorization;
}

export interface McpMountOptions {
  readonlyEndpoint: boolean;
  allowedModules?: string[];
  toolFilterMode?: EndpointToolFilterMode;
  toolList?: string[];
  endpointSlug?: string | null;
  usedToolNames?: Set<string>;
}

export interface McpMountResult {
  mountedTools: number;
  mountedPrompts: number;
}

export interface McpProvider {
  readonly id: string;
  readonly name: string;
  readonly kind: McpProviderKind;
  getDescriptor(): McpModuleDescriptor;
  getToolDescriptors(): McpToolDescriptor[];
  mount(
    server: McpServer,
    token: VerifiedMcpToken,
    options: McpMountOptions,
  ): McpMountResult;
}
