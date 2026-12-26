import type { McpScope } from "./enums.js";

export interface ApiKeyRecord {
  id: string;
  name: string;
  keyPrefix: string;
  userId: string;
  userName: string;
  userEmail: string | null;
  scopes: McpScope[];
  allowedServerIds: string[];
  allowedModules: string[];
  endpointSlug: string | null;
  readonlyOnly: boolean;
  expiresAt: number | null;
  revokedAt: number | null;
  lastUsedAt: number | null;
  createdAt: number;
}

export interface CreateApiKeyInput {
  name: string;
  scopes: McpScope[];
  allowedServerIds: string[];
  allowedModules?: string[];
  endpointSlug?: string | null;
  readonlyOnly?: boolean;
  expiresInDays?: number | null;
}

export interface CreateApiKeyResponse {
  apiKey: ApiKeyRecord;
  secret: string;
}
