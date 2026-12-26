import type { Request, Response, NextFunction } from "express";
import { CONFIG } from "../config/index.js";
import { ForbiddenError } from "../errors/index.js";

/**
 * Sets HTTP security headers on every response, including
 * clickjacking protection (especially critical for /oauth/consent).
 */
export function securityHeaders(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  const scriptSrc =
    req.path === "/api/docs" ? "'self' 'unsafe-inline'" : "'self'";
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'self'; script-src ${scriptSrc}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`,
  );

  if (CONFIG.PUBLIC_URL.startsWith("https://")) {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains",
    );
  }

  if (
    req.path.startsWith("/api/") ||
    req.path.startsWith("/oauth") ||
    req.path.startsWith("/.well-known") ||
    req.path === "/mcp" ||
    req.path.startsWith("/mcp/") ||
    req.path === "/mcp-readonly"
  ) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
  }

  next();
}

export function getAllowedDashboardOrigins(): Set<string> {
  const allowed = new Set<string>();
  try {
    allowed.add(new URL(CONFIG.PUBLIC_URL).origin.toLowerCase());
  } catch {
    // ignore malformed PUBLIC_URL
  }

  for (const raw of CONFIG.CORS_ORIGINS) {
    if (raw === "*") continue;
    try {
      allowed.add(new URL(raw).origin.toLowerCase());
    } catch {
      // ignore invalid origin entry
    }
  }

  if (!CONFIG.IS_PROD) {
    allowed.add("http://localhost:5175");
    allowed.add("http://127.0.0.1:5175");
    allowed.add(`http://localhost:${CONFIG.PORT}`);
    allowed.add(`http://127.0.0.1:${CONFIG.PORT}`);
  }

  return allowed;
}

/**
 * Same-origin CSRF check for cookie-authenticated Dashboard API write requests.
 * Verifies that mutating requests with an Origin/Referer header come from an allowed dashboard origin.
 */
export function requireSameOriginForCookieMutations(
  req: Request,
  _res: Response,
  next: NextFunction,
): void {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return next();
  }

  // Non-cookie Bearer token clients are not vulnerable to browser CSRF
  const hasBearer = Boolean(req.headers.authorization?.startsWith("Bearer "));
  const hasSessionCookie = Boolean(req.cookies?.[CONFIG.SESSION_COOKIE_NAME]);
  if (hasBearer && !hasSessionCookie) {
    return next();
  }

  const originHeader = req.headers.origin;
  const refererHeader = req.headers.referer;
  const candidate = originHeader || refererHeader;

  if (!candidate) {
    // Allow non-browser / same-origin requests without Origin/Referer when no cookie is present
    if (!hasSessionCookie) return next();
    return next(
      new ForbiddenError("Missing Origin header on cookie-authenticated mutation"),
    );
  }

  try {
    const parsedOrigin = new URL(candidate).origin.toLowerCase();
    const allowed = getAllowedDashboardOrigins();
    const hostHeader = req.headers.host;
    if (hostHeader) {
      allowed.add(`http://${hostHeader.toLowerCase()}`);
      allowed.add(`https://${hostHeader.toLowerCase()}`);
    }

    if (!allowed.has(parsedOrigin)) {
      return next(
        new ForbiddenError(`Cross-origin request from '${parsedOrigin}' rejected`),
      );
    }
    next();
  } catch {
    next(new ForbiddenError("Invalid Origin header"));
  }
}
