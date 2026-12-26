import net from "node:net";
import type { Request, Response, NextFunction } from "express";
import { CONFIG } from "../config/index.js";
import { isTrustedProxyPeer } from "./request-context.js";
import {
  EndpointsService,
  getPrimaryHostname,
  type ResolvedEndpointConfig,
} from "../../features/endpoints/service/endpoints.service.js";

export interface CustomDomainContext {
  hostname: string;
  origin: string;
  endpoint: ResolvedEndpointConfig;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      customDomain?: CustomDomainContext;
    }
  }
}

const STRICT_HOST_HEADER_RE =
  /^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::(\d{1,5}))?$/;

function extractRawHost(req: Request): string | null {
  const trustedProxy = isTrustedProxyPeer(req);
  const forwardedHost = trustedProxy ? req.headers["x-forwarded-host"] : undefined;
  const raw =
    typeof forwardedHost === "string" && forwardedHost.trim()
      ? forwardedHost.split(",")[0]?.trim()
      : Array.isArray(forwardedHost) && forwardedHost[0]?.trim()
        ? forwardedHost[0].split(",")[0]?.trim()
        : req.headers.host;

  if (!raw) return null;
  return raw.trim().toLowerCase();
}

function parseStrictHostHeader(
  rawHost: string,
): { hostname: string; port: number | null } | null {
  const cleaned = rawHost.trim().toLowerCase().replace(/\.+(?=:|$)/, "");

  if (cleaned.startsWith("[")) {
    const ipv6Match = /^\[([0-9a-f:]+)\](?::(\d{1,5}))?$/.exec(cleaned);
    if (!ipv6Match || !net.isIPv6(ipv6Match[1]!)) return null;
    const port = ipv6Match[2] ? Number.parseInt(ipv6Match[2], 10) : null;
    if (port !== null && (port < 1 || port > 65535)) return null;
    return { hostname: `[${ipv6Match[1]!}]`, port };
  }

  const match = STRICT_HOST_HEADER_RE.exec(cleaned);
  if (!match) return null;

  const hostname = match[1]!;
  if (hostname.length > 253) return null;

  if (!match[2]) {
    return { hostname, port: null };
  }

  const port = Number.parseInt(match[2], 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return { hostname, port };
}

function extractProtocol(req: Request): "https" | "http" {
  // Never allow header downgrade to http in HTTPS production deployments
  if (CONFIG.IS_PROD && CONFIG.PUBLIC_URL.startsWith("https://")) {
    return "https";
  }

  if (isTrustedProxyPeer(req)) {
    const forwardedProto = req.headers["x-forwarded-proto"];
    const firstProto =
      typeof forwardedProto === "string"
        ? forwardedProto.split(",")[0]?.trim().toLowerCase()
        : Array.isArray(forwardedProto)
          ? forwardedProto[0]?.split(",")[0]?.trim().toLowerCase()
          : undefined;

    if (firstProto === "https") return "https";
    if (firstProto === "http") return "http";
  }

  if (req.secure || CONFIG.PUBLIC_URL.startsWith("https://")) return "https";
  return "http";
}

function isAllowedCustomDomainPath(pathname: string): boolean {
  if (pathname === "/" || pathname === "/mcp") return true;
  if (pathname.startsWith("/.well-known/")) return true;
  if (
    pathname === "/oauth/register" ||
    pathname === "/oauth/authorize" ||
    pathname === "/oauth/token" ||
    pathname === "/oauth/revoke"
  ) {
    return true;
  }
  return false;
}

/**
 * Host-based routing middleware for Endpoint Custom Domains.
 *
 * Only hostnames explicitly registered by an ADMIN on an endpoint in `mcp_endpoints`
 * are recognized (strict allowlist -> immune to Host Header Injection).
 * On a matched custom domain:
 * - Exposes ONLY MCP (`/mcp` & root `/`) + OAuth 2.1 (`/.well-known/*`, `/oauth/*`)
 * - Blocks the Admin Dashboard & `/api/v1/*` with 404 (minimizing attack surface)
 * - Populates `req.customDomain` & `req.mcpEndpoint` so OAuth metadata, WWW-Authenticate,
 *   RFC 8707 resource binding, and tool execution all use the custom domain origin.
 */
export function customDomainMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const rawHost = extractRawHost(req);
  if (!rawHost) {
    next();
    return;
  }

  const parsedHost = parseStrictHostHeader(rawHost);
  if (!parsedHost) {
    res.status(400).json({
      error: "INVALID_HOST",
      message: "Malformed Host or X-Forwarded-Host header",
    });
    return;
  }

  const { hostname, port } = parsedHost;

  // Fast-path for the primary dashboard host
  const primaryHost = getPrimaryHostname();
  if (primaryHost && hostname === primaryHost) {
    next();
    return;
  }

  const match = EndpointsService.findByCustomDomain(hostname);
  if (!match) {
    // Unknown host (localhost, pod IP for K8s health probe, etc.) -> fall through normally
    next();
    return;
  }

  if (!match.enabled) {
    res.status(404).json({
      error: "not_found",
      error_description: `MCP endpoint for custom domain '${hostname}' is disabled`,
    });
    return;
  }

  const proto = extractProtocol(req);
  const allowCustomPort = !(
    CONFIG.IS_PROD && CONFIG.PUBLIC_URL.startsWith("https://")
  );
  const includePort =
    allowCustomPort &&
    port !== null &&
    !((proto === "https" && port === 443) ||
      (proto === "http" && port === 80));
  const origin = `${proto}://${hostname}${includePort ? `:${port}` : ""}`;

  const boundEndpoint: ResolvedEndpointConfig = {
    ...match.endpoint,
    resourceUrl: `${origin}/mcp`,
  };

  req.customDomain = {
    hostname,
    origin,
    endpoint: boundEndpoint,
  };
  req.mcpEndpoint = boundEndpoint;

  // Block Dashboard UI, /api/v1/*, /mcp-readonly, and other /mcp/:slug routes
  const normalizedPath =
    req.path.length > 1 ? req.path.replace(/\/+$/, "") : req.path;
  if (!isAllowedCustomDomainPath(normalizedPath)) {
    res.status(404).json({
      error: "not_found",
      error_description:
        "This custom domain only serves its assigned MCP endpoint and OAuth 2.1 protocol routes",
    });
    return;
  }

  // JSON info response for plain GET / (non-SSE, unauthenticated)
  if (
    normalizedPath === "/" &&
    req.method === "GET" &&
    !req.headers.authorization &&
    !req.headers["x-api-key"] &&
    !(req.headers.accept ?? "").includes("text/event-stream")
  ) {
    res.status(200).json({
      service: "PrivateMCP",
      endpoint: boundEndpoint.name,
      slug: boundEndpoint.slug,
      readonlyOnly: boundEndpoint.readonlyOnly,
      mcpEndpoint: `${origin}/mcp`,
      oauthProtectedResource: `${origin}/.well-known/oauth-protected-resource`,
      oauthAuthorizationServer: `${origin}/.well-known/oauth-authorization-server`,
    });
    return;
  }

  next();
}
