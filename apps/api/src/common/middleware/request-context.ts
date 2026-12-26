import { AsyncLocalStorage } from "node:async_hooks";
import net from "node:net";
import type { Request } from "express";
import { CONFIG } from "../config/index.js";
import { randomId } from "../crypto/index.js";

export interface RequestAuditContext {
  requestId: string;
  ipAddress: string | null;
  userAgent: string | null;
  method: string;
  path: string;
}

const storage = new AsyncLocalStorage<RequestAuditContext>();

export function normalizeIp(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const unbracketed =
    trimmed.startsWith("[") && trimmed.endsWith("]")
      ? trimmed.slice(1, -1)
      : trimmed;
  const cleaned = unbracketed.toLowerCase().startsWith("::ffff:")
    ? unbracketed.slice(7)
    : unbracketed;
  if (!cleaned || net.isIP(cleaned) === 0) return null;
  return cleaned;
}

export function isPrivateOrLoopbackIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map((n) => Number.parseInt(n, 10));
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === "::1" ||
      lower === "::" ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("fe8") ||
      lower.startsWith("fe9") ||
      lower.startsWith("fea") ||
      lower.startsWith("feb")
    );
  }
  return false;
}

export function isTrustedProxyPeer(req: Request): boolean {
  const peerIp = normalizeIp(req.socket?.remoteAddress ?? null);
  if (!peerIp) return true;
  return isPrivateOrLoopbackIp(peerIp);
}

function parseForwardedForHeader(raw: string): string | null {
  const ips = raw
    .split(",")
    .map((part) => normalizeIp(part))
    .filter((ip): ip is string => Boolean(ip));
  if (ips.length === 0) return null;

  // Walk right-to-left to pick the closest untrusted (public) client hop,
  // defeating attacker-spoofed leftmost X-Forwarded-For entries.
  for (let i = ips.length - 1; i >= 0; i -= 1) {
    if (!isPrivateOrLoopbackIp(ips[i]!)) {
      return ips[i]!;
    }
  }
  return ips[0] ?? null;
}

export function extractClientIp(req: Request): string | null {
  const peerIp = normalizeIp(req.socket?.remoteAddress ?? null);

  // Never trust forwarded proxy headers when the direct TCP peer is a public IP
  if (peerIp && !isPrivateOrLoopbackIp(peerIp)) {
    return peerIp;
  }

  if (CONFIG.TRUST_CF_CONNECTING_IP) {
    const cfIp = req.headers["cf-connecting-ip"];
    if (typeof cfIp === "string") {
      const parsed = normalizeIp(cfIp);
      if (parsed) return parsed;
    }
  }

  const realIp = req.headers["x-real-ip"];
  if (typeof realIp === "string") {
    const parsed = normalizeIp(realIp);
    if (parsed) return parsed;
  }

  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string") {
    const parsed = parseForwardedForHeader(forwarded);
    if (parsed) return parsed;
  } else if (Array.isArray(forwarded) && forwarded.length > 0) {
    const parsed = parseForwardedForHeader(forwarded.join(","));
    if (parsed) return parsed;
  }

  return normalizeIp(req.ip) || peerIp;
}

export function extractUserAgent(req: Request): string | null {
  const ua = req.headers["user-agent"];
  if (typeof ua === "string" && ua.trim()) {
    return ua.trim().slice(0, 300);
  }
  if (Array.isArray(ua) && ua[0]?.trim()) {
    return ua[0].trim().slice(0, 300);
  }
  return null;
}

export function buildRequestContext(req: Request): RequestAuditContext {
  const incomingReqId = req.headers["x-request-id"];
  const requestId =
    typeof incomingReqId === "string" && incomingReqId.trim().length > 0
      ? incomingReqId.trim().slice(0, 64)
      : randomId("req");

  return {
    requestId,
    ipAddress: extractClientIp(req),
    userAgent: extractUserAgent(req),
    method: req.method,
    path: req.originalUrl || req.path,
  };
}

export function runWithRequestContext<T>(
  ctx: RequestAuditContext,
  fn: () => T,
): T {
  return storage.run(ctx, fn);
}

export function getRequestContext(): RequestAuditContext | undefined {
  return storage.getStore();
}
