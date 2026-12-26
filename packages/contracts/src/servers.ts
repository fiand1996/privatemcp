import type { ServerAuthType, ServerDriver, ServerStatus } from "./enums.js";

export interface ServerRecord {
  id: string;
  name: string;
  description: string | null;
  driver: ServerDriver;
  host: string | null;
  port: number | null;
  username: string | null;
  authType: ServerAuthType;
  hasCredential: boolean;
  hostKeyFingerprint: string | null;
  guardrailsEnabled: boolean;
  allowedPaths: string[];
  blockedPaths: string[];
  blockedCommands: string[];
  tags: string[];
  status: ServerStatus;
  lastCheckedAt: number | null;
  lastError: string | null;
  osInfo: string | null;
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface ServerCreateInput {
  name: string;
  description?: string;
  driver: ServerDriver;
  host?: string;
  port?: number;
  username?: string;
  authType?: ServerAuthType;
  credential?: string;
  passphrase?: string;
  hostKeyFingerprint?: string | null;
  guardrailsEnabled?: boolean;
  allowedPaths?: string[];
  blockedPaths?: string[];
  blockedCommands?: string[];
  tags?: string[];
  enabled?: boolean;
}

export interface ServerUpdateInput {
  name?: string;
  description?: string;
  host?: string;
  port?: number;
  username?: string;
  authType?: ServerAuthType;
  credential?: string;
  passphrase?: string;
  hostKeyFingerprint?: string | null;
  guardrailsEnabled?: boolean;
  allowedPaths?: string[];
  blockedPaths?: string[];
  blockedCommands?: string[];
  tags?: string[];
  enabled?: boolean;
}

export interface ServerTestResult {
  serverId: string;
  ok: boolean;
  latencyMs: number;
  hostname?: string;
  osInfo?: string;
  uptime?: string;
  error?: string;
}

export interface FileRevisionRecord {
  id: string;
  serverId: string;
  path: string;
  operation: string;
  bytesBefore: number;
  userId: string | null;
  userName: string | null;
  createdAt: number;
}
