import type { McpProviderKind, McpScope } from "./enums.js";

export type McpToolRisk = "low" | "medium" | "high";

export interface McpToolParameter {
  name: string;
  type: string;
  required: boolean;
  defaultValue?: string;
  description: string;
}

export interface McpToolDescriptor {
  name: string;
  moduleId: string;
  moduleName: string;
  title: string;
  description: string;
  requiredScope: McpScope;
  readonlyAvailable: boolean;
  risk: McpToolRisk;
  parameters: McpToolParameter[];
  exampleArgs: Record<string, unknown>;
}

export interface McpModuleDescriptor {
  id: string;
  name: string;
  description: string;
  version: string;
  kind: McpProviderKind;
  toolCount: number;
  promptCount: number;
  readonlyToolCount: number;
}

export interface TestToolInput {
  moduleId: string;
  toolName: string;
  arguments?: Record<string, unknown>;
  readonly?: boolean;
}

export interface TestToolContentBlock {
  type: string;
  text?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface TestToolResult {
  ok: boolean;
  moduleId: string;
  toolName: string;
  readonly: boolean;
  isError: boolean;
  durationMs: number;
  content: TestToolContentBlock[];
  structuredContent?: Record<string, unknown>;
}
