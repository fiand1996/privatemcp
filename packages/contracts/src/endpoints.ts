import type { EndpointToolFilterMode, McpProviderKind } from "./enums.js";

export interface BuiltinEndpointSummary {
  slug: "mcp" | "mcp-readonly";
  name: string;
  description: string;
  readonlyOnly: boolean;
  url: string;
  toolCount: number;
}

export interface ProviderEndpointSummary {
  slug: string;
  name: string;
  description: string;
  kind: McpProviderKind;
  url: string;
  toolCount: number;
  overriddenByCustom: boolean;
}

export interface McpEndpointRecord {
  id: string;
  slug: string;
  name: string;
  description: string;
  enabled: boolean;
  readonlyOnly: boolean;
  providerIds: string[];
  toolFilterMode: EndpointToolFilterMode;
  toolList: string[];
  toolCount: number;
  customDomains: string[];
  customDomainUrls: string[];
  url: string;
  createdAt: number;
  updatedAt: number;
}

export interface EndpointsListResponse {
  builtins: BuiltinEndpointSummary[];
  providerEndpoints: ProviderEndpointSummary[];
  items: McpEndpointRecord[];
}

export interface CreateEndpointInput {
  slug: string;
  name: string;
  description?: string;
  enabled?: boolean;
  readonlyOnly?: boolean;
  providerIds: string[];
  toolFilterMode?: EndpointToolFilterMode;
  toolList?: string[];
  customDomains?: string[];
}

export interface UpdateEndpointInput {
  name?: string;
  description?: string;
  enabled?: boolean;
  readonlyOnly?: boolean;
  providerIds?: string[];
  toolFilterMode?: EndpointToolFilterMode;
  toolList?: string[];
  customDomains?: string[];
}
