import type { UserRole } from "./enums.js";

export interface UserProfile {
  id: string;
  sub: string;
  username: string | null;
  email: string | null;
  name: string;
  picture: string | null;
  role: UserRole;
  provider: string;
  hasPassword: boolean;
  createdAt: number;
  lastLoginAt: number;
}

export interface AuthConfigInfo {
  setupRequired: boolean;
  oidcEnabled: boolean;
  oidcProviderName: string;
  issuerUrl: string;
  mcpEndpoint: string;
  mcpReadonlyEndpoint: string;
}
