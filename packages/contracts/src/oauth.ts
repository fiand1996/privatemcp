import type { McpScope } from "./enums.js";
import type { ServerRecord } from "./servers.js";

export interface OAuthClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  grantTypes: string[];
  scope: string;
  createdAt: number;
}

export interface OAuthTokenRecord {
  id: string;
  clientId: string;
  clientName: string;
  userId: string;
  userName: string;
  userEmail: string | null;
  scopes: McpScope[];
  allowedServerIds: string[];
  resource: string | null;
  expiresAt: number;
  refreshExpiresAt: number | null;
  revokedAt: number | null;
  lastUsedAt: number | null;
  createdAt: number;
}

export interface OAuthConsentDetails {
  consentId: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  requestedScopes: McpScope[];
  resource: string | null;
  readonlyResource: boolean;
  endpointSlug: string | null;
  endpointName: string;
  providerIds: string[];
  requiresServers: boolean;
  servers: ServerRecord[];
}

export interface OAuthConsentApproveInput {
  consentId: string;
  approved: boolean;
  scopes: McpScope[];
  allowedServerIds: string[];
}

export interface OAuthConsentDecisionResponse {
  redirectTo: string;
}
