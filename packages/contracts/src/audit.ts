import type { AuditAuthType, AuditCategory, AuditStatus } from "./enums.js";

export interface AuditLogEntry {
  id: string;
  category: AuditCategory;
  action: string;
  authType: AuditAuthType;
  userId: string | null;
  userName: string | null;
  clientId: string | null;
  clientName: string | null;
  tokenId: string | null;
  serverId: string | null;
  serverName: string | null;
  endpointSlug: string | null;
  providerId: string | null;
  targetType: string | null;
  targetId: string | null;
  toolName: string;
  argsJson: string;
  outputPreview: string | null;
  status: AuditStatus;
  errorMessage: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  requestId: string | null;
  durationMs: number;
  createdAt: number;
}

export interface AuditLogListResponse {
  items: AuditLogEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditStats {
  total: number;
  success: number;
  error: number;
  denied: number;
  last24h: number;
  toolCalls: number;
  authEvents: number;
  adminMutations: number;
}
