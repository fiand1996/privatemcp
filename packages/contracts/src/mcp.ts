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
