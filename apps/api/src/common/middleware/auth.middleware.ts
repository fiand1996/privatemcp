import type { Request, Response, NextFunction } from "express";
import {
  AuditAuthType,
  AuditStatus,
  McpAuthType,
  UserRole,
  type UserProfile,
} from "@repo/contracts";
import { CONFIG } from "../config/index.js";
import { constantTimeEqual } from "../crypto/index.js";
import { AuditService } from "../../features/audit/service/audit.service.js";
import { AuthService } from "../../features/auth/service/auth.service.js";
import {
  OAuthService,
  type VerifiedMcpToken,
} from "../../features/oauth/service/oauth.service.js";
import {
  API_KEY_PREFIX,
  ApiKeysService,
} from "../../features/api-keys/service/api-keys.service.js";
import {
  EndpointsService,
  type ResolvedEndpointConfig,
} from "../../features/endpoints/service/endpoints.service.js";
import { ForbiddenError, UnauthorizedError } from "../errors/index.js";

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      dashboardUser?: UserProfile;
      mcpToken?: VerifiedMcpToken;
      mcpEndpoint?: ResolvedEndpointConfig;
    }
  }
}

export async function requireDashboardAuth(
  req: Request,
  _res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const cookieToken = req.cookies?.[CONFIG.SESSION_COOKIE_NAME] as
      | string
      | undefined;
    const authHeader = req.headers.authorization;
    const bearerToken =
      authHeader && authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : undefined;

    const rawToken = cookieToken || bearerToken;
    if (!rawToken) {
      throw new UnauthorizedError("Dashboard authentication required");
    }

    if (
      rawToken.startsWith("amcp_at_") ||
      rawToken.startsWith(API_KEY_PREFIX)
    ) {
      throw new UnauthorizedError(
        "MCP tokens and API keys cannot be used to access the Dashboard API",
      );
    }

    const payload = AuthService.verifySessionToken(rawToken);
    const sessionRecord = await AuthService.getUserForSession(payload.userId);
    if (!sessionRecord) {
      throw new UnauthorizedError("Authenticated user not found");
    }
    if ((payload.tokenVersion ?? 0) !== sessionRecord.tokenVersion) {
      throw new UnauthorizedError("Session has been revoked. Please sign in again.");
    }

    req.dashboardUser = sessionRecord.user;
    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Authorizes read-only aggregate metrics requests via either:
 * 1) Dedicated `METRICS_API_KEY` env secret (sent in `X-API-Key` or `Authorization: Bearer`), or
 * 2) Standard authenticated Dashboard session.
 *
 * Strictly rejects MCP API keys (`pmcp_k_...`) and OAuth tokens (`amcp_at_...`).
 */
export async function requireMetricsAuth(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const configuredKey = CONFIG.METRICS_API_KEY;
  if (configuredKey) {
    const rawApiKeyHeader = req.headers["x-api-key"];
    const headerKey =
      typeof rawApiKeyHeader === "string"
        ? rawApiKeyHeader.trim()
        : Array.isArray(rawApiKeyHeader)
          ? rawApiKeyHeader[0]?.trim()
          : undefined;
    const authHeader = req.headers.authorization;
    const bearerKey =
      authHeader && authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : undefined;

    const providedKey = headerKey || bearerKey;
    if (providedKey && constantTimeEqual(providedKey, configuredKey)) {
      next();
      return;
    }
  }

  return requireDashboardAuth(req, res, next);
}

export function requireRole(allowedRoles: UserRole[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const user = req.dashboardUser;
    if (!user) {
      return next(new UnauthorizedError("Dashboard authentication required"));
    }
    if (!allowedRoles.includes(user.role)) {
      return next(
        new ForbiddenError(
          `Insufficient role: requires one of [${allowedRoles.join(", ")}]`,
        ),
      );
    }
    next();
  };
}

function authenticateMcpRequest(
  req: Request,
  res: Response,
  next: NextFunction,
  target: {
    readonlyEndpoint: boolean;
    targetSlug: string;
    targetPath: string;
    metadataPath: string;
    issuerOrigin: string;
    customDomain: string | null;
  },
): void {
  const requiredScopeHint = target.readonlyEndpoint
    ? "mcp:read"
    : "mcp:read mcp:write mcp:exec";
  const challengeHeader = `Bearer resource_metadata="${target.issuerOrigin}${target.metadataPath}", scope="${requiredScopeHint}"`;
  const targetId = target.customDomain
    ? `${target.issuerOrigin}/mcp`
    : target.targetPath;

  const authHeader = req.headers.authorization;
  const rawApiKeyHeader = req.headers["x-api-key"];
  const apiKeyFromHeader =
    typeof rawApiKeyHeader === "string"
      ? rawApiKeyHeader.trim()
      : Array.isArray(rawApiKeyHeader)
        ? rawApiKeyHeader[0]?.trim()
        : undefined;

  const bearerCredential =
    authHeader && authHeader.startsWith("Bearer ")
      ? authHeader.slice(7).trim()
      : undefined;

  const rawCredential = bearerCredential || apiKeyFromHeader;
  if (!rawCredential) {
    res.setHeader("WWW-Authenticate", challengeHeader);
    res.status(401).json({
      error: "unauthorized",
      error_description:
        "OAuth 2.1 Bearer access token or MCP API key required",
    });
    return;
  }

  try {
    const verified =
      ApiKeysService.isApiKey(rawCredential) ||
      (!bearerCredential && Boolean(apiKeyFromHeader))
        ? ApiKeysService.verifyApiKey(rawCredential)
        : OAuthService.verifyAccessToken(rawCredential);

    if (verified.resource) {
      const boundTarget = EndpointsService.resolveResourceTarget(
        verified.resource,
      );
      const authType =
        verified.authType === McpAuthType.API_KEY
          ? AuditAuthType.API_KEY
          : AuditAuthType.OAUTH;

      const denyAccess = (msg: string, details: Record<string, unknown>) => {
        AuditService.recordAuthEvent({
          action: "mcp.access.denied",
          authType,
          status: AuditStatus.DENIED,
          userId: verified.userId,
          userName: verified.userName,
          clientId: verified.clientId,
          clientName: verified.clientName,
          tokenId: verified.tokenId,
          endpointSlug: target.targetSlug,
          targetType: "endpoint",
          targetId,
          details,
          errorMessage: msg,
        });
        res.setHeader(
          "WWW-Authenticate",
          `${challengeHeader}, error="insufficient_scope"`,
        );
        res.status(403).json({
          error: "insufficient_scope",
          error_description: msg,
        });
      };

      if (!boundTarget) {
        denyAccess(
          `Credential bound to disabled or unknown resource '${verified.resource}'`,
          { boundResource: verified.resource, targetId },
        );
        return;
      }

      if (verified.authType === McpAuthType.OAUTH) {
        // Strict RFC 8707 resource binding: OAuth tokens are locked to both endpoint slug AND custom-domain host
        const slugMatches = boundTarget.slug === target.targetSlug;
        const domainMatches = boundTarget.customDomain === target.customDomain;
        if (!slugMatches || !domainMatches) {
          denyAccess(
            `Access token bound to '${boundTarget.resourceUrl}' cannot access '${targetId}'`,
            {
              boundResource: boundTarget.resourceUrl,
              boundSlug: boundTarget.slug,
              boundCustomDomain: boundTarget.customDomain,
              targetSlug: target.targetSlug,
              targetCustomDomain: target.customDomain,
            },
          );
          return;
        }
      } else {
        // API Key resource binding:
        // - Generic /mcp-readonly restriction blocks non-readonly endpoints
        // - Specific endpointSlug binding matches both /mcp/:slug and its custom domain(s)
        if (boundTarget.slug === "mcp-readonly") {
          if (!target.readonlyEndpoint) {
            denyAccess(
              `Credential restricted to read-only cannot access '${targetId}'`,
              { boundSlug: boundTarget.slug, targetSlug: target.targetSlug },
            );
            return;
          }
        } else if (boundTarget.slug !== target.targetSlug) {
          denyAccess(
            `API key bound to '${boundTarget.slug}' cannot access '${target.targetSlug}'`,
            { boundSlug: boundTarget.slug, targetSlug: target.targetSlug },
          );
          return;
        }
      }
    }

    req.mcpToken = verified;
    next();
  } catch {
    AuditService.recordAuthEvent({
      action: "mcp.auth.failed",
      authType: ApiKeysService.isApiKey(rawCredential)
        ? AuditAuthType.API_KEY
        : AuditAuthType.OAUTH,
      status: AuditStatus.DENIED,
      endpointSlug: target.targetSlug,
      targetType: "endpoint",
      targetId,
      details: {
        credentialPrefix: rawCredential.slice(0, 12),
        targetPath: target.targetPath,
        customDomain: target.customDomain,
      },
      errorMessage: "Access token or API key is invalid, revoked, or expired",
    });
    res.setHeader(
      "WWW-Authenticate",
      `${challengeHeader}, error="invalid_token"`,
    );
    res.status(401).json({
      error: "invalid_token",
      error_description:
        "Access token or API key is invalid, revoked, or expired",
    });
  }
}

export function createMcpAuthMiddleware(readonlyEndpoint: boolean) {
  const defaultSlug = readonlyEndpoint ? "mcp-readonly" : "mcp";
  const defaultTargetPath = readonlyEndpoint ? "/mcp-readonly" : "/mcp";
  const defaultMetadataPath = readonlyEndpoint
    ? "/.well-known/oauth-protected-resource/mcp-readonly"
    : "/.well-known/oauth-protected-resource/mcp";

  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.customDomain) {
      const ep = req.customDomain.endpoint;
      req.mcpEndpoint = ep;
      authenticateMcpRequest(req, res, next, {
        readonlyEndpoint: ep.readonlyOnly,
        targetSlug: ep.slug,
        targetPath: "/mcp",
        metadataPath: "/.well-known/oauth-protected-resource/mcp",
        issuerOrigin: req.customDomain.origin,
        customDomain: req.customDomain.hostname,
      });
      return;
    }

    authenticateMcpRequest(req, res, next, {
      readonlyEndpoint,
      targetSlug: defaultSlug,
      targetPath: defaultTargetPath,
      metadataPath: defaultMetadataPath,
      issuerOrigin: CONFIG.PUBLIC_URL,
      customDomain: null,
    });
  };
}

export function createScopedMcpAuthMiddleware() {
  return (req: Request, res: Response, next: NextFunction): void => {
    const rawSlug = String(req.params.slug ?? "")
      .trim()
      .toLowerCase();
    let endpoint: ResolvedEndpointConfig;
    try {
      endpoint = EndpointsService.getActiveBySlug(rawSlug);
    } catch {
      res.status(404).json({
        error: "not_found",
        error_description: `MCP endpoint '/mcp/${rawSlug}' not found or disabled`,
      });
      return;
    }

    req.mcpEndpoint = endpoint;
    authenticateMcpRequest(req, res, next, {
      readonlyEndpoint: endpoint.readonlyOnly,
      targetSlug: endpoint.slug,
      targetPath: `/mcp/${endpoint.slug}`,
      metadataPath: `/.well-known/oauth-protected-resource/mcp/${endpoint.slug}`,
      issuerOrigin: CONFIG.PUBLIC_URL,
      customDomain: null,
    });
  };
}
