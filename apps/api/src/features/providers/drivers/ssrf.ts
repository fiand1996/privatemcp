import type { LookupAddress } from "node:dns";
import dns from "node:dns/promises";
import net from "node:net";
import {
  Agent,
  fetch as undiciFetch,
  type Dispatcher,
  type RequestInit as UndiciRequestInit,
} from "undici";
import { AppError } from "../../../common/errors/index.js";

export type DnsResolveAllFn = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsResolveAll: DnsResolveAllFn = (hostname) =>
  dns.lookup(hostname, { all: true });

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const trimmed = rawIp.trim();
  const ip =
    trimmed.startsWith("[") && trimmed.endsWith("]")
      ? trimmed.slice(1, -1)
      : trimmed;

  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split(".").map((n) => Number.parseInt(n, 10));
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && c === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("ff")) return true;
    if (
      lower.startsWith("fe8") ||
      lower.startsWith("fe9") ||
      lower.startsWith("fea") ||
      lower.startsWith("feb")
    ) {
      return true;
    }
    // NAT64 well-known prefix (64:ff9b::/96), 6to4 (2002::/16), Teredo (2001:0::/32)
    if (
      lower.startsWith("64:ff9b:") ||
      lower.startsWith("2002:") ||
      lower.startsWith("2001:0:") ||
      lower.startsWith("2001:0000:") ||
      lower.startsWith("2001::")
    ) {
      return true;
    }
    if (lower.startsWith("::ffff:")) {
      const rest = lower.slice(7);
      if (net.isIPv4(rest)) {
        return isPrivateOrReservedIp(rest);
      }
      // Handle Node URL normalized hex IPv4-mapped IPv6 (e.g. ::ffff:7f00:1)
      const hexParts = rest.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0]!, 16);
        const lo = Number.parseInt(hexParts[1]!, 16);
        if (
          Number.isFinite(hi) &&
          Number.isFinite(lo) &&
          hi >= 0 &&
          hi <= 0xffff &&
          lo >= 0 &&
          lo <= 0xffff
        ) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIp(ipv4);
        }
      }
      return true;
    }
    return false;
  }

  return true;
}

function isBlockedLocalHostname(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/\.+$/, "");
  return (
    clean === "localhost" ||
    clean.endsWith(".localhost") ||
    clean.endsWith(".local") ||
    clean.endsWith(".internal")
  );
}

function unbracketHost(host: string): string {
  const lower = host.trim().toLowerCase();
  return lower.startsWith("[") && lower.endsWith("]")
    ? lower.slice(1, -1)
    : lower;
}

export function assertSafeUpstreamUrlSyntax(
  rawUrl: string,
  allowPrivateNetwork: boolean,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AppError("Invalid upstream MCP URL", 400, "INVALID_UPSTREAM_URL");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new AppError(
      "Upstream MCP URL must use http:// or https://",
      400,
      "INVALID_UPSTREAM_URL",
    );
  }

  if (!allowPrivateNetwork && parsed.protocol !== "https:") {
    throw new AppError(
      "Public upstream MCP URLs must use https:// (enable 'Allow Private/LAN Network' for local http:// endpoints)",
      400,
      "SSRF_BLOCKED",
    );
  }

  if (parsed.username || parsed.password || parsed.hash) {
    throw new AppError(
      "Upstream MCP URL must not contain embedded credentials or fragments",
      400,
      "INVALID_UPSTREAM_URL",
    );
  }

  if (allowPrivateNetwork) {
    return parsed;
  }

  const host = parsed.hostname.toLowerCase();
  if (isBlockedLocalHostname(host)) {
    throw new AppError(
      "Upstream URL points to a local/private host; enable 'Allow Private/LAN Network' if intended",
      400,
      "SSRF_BLOCKED",
    );
  }

  const unbracketed = unbracketHost(host);
  if (net.isIP(unbracketed) && isPrivateOrReservedIp(unbracketed)) {
    throw new AppError(
      "Upstream URL points to a private/reserved IP address; enable 'Allow Private/LAN Network' if intended",
      400,
      "SSRF_BLOCKED",
    );
  }

  return parsed;
}

export async function assertSafeUpstreamUrl(
  rawUrl: string,
  allowPrivateNetwork: boolean,
  resolveAll: DnsResolveAllFn = defaultDnsResolveAll,
): Promise<URL> {
  const parsed = assertSafeUpstreamUrlSyntax(rawUrl, allowPrivateNetwork);
  if (allowPrivateNetwork) {
    return parsed;
  }

  const unbracketed = unbracketHost(parsed.hostname);
  if (net.isIP(unbracketed)) {
    return parsed;
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await resolveAll(unbracketed);
  } catch {
    throw new AppError(
      `Failed to resolve upstream hostname '${unbracketed}'`,
      400,
      "UPSTREAM_DNS_ERROR",
    );
  }

  if (
    addresses.length === 0 ||
    addresses.some((a) => isPrivateOrReservedIp(a.address))
  ) {
    throw new AppError(
      "Upstream URL resolves to a private/reserved IP address; enable 'Allow Private/LAN Network' if intended",
      400,
      "SSRF_BLOCKED",
    );
  }

  return parsed;
}

export function assertSafePublicHttpsUrlSyntax(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AppError("Invalid HTTPS URL", 400, "INVALID_CLIENT");
  }

  if (parsed.protocol !== "https:") {
    throw new AppError("CIMD/JWKS URL must use https://", 400, "INVALID_CLIENT");
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new AppError(
      "CIMD/JWKS URL must not contain credentials or fragment",
      400,
      "INVALID_CLIENT",
    );
  }

  const host = parsed.hostname.toLowerCase();
  if (isBlockedLocalHostname(host)) {
    throw new AppError(
      "CIMD/JWKS hostname is blocked by SSRF protection",
      400,
      "INVALID_CLIENT",
    );
  }

  const unbracketed = unbracketHost(host);
  if (net.isIP(unbracketed) && isPrivateOrReservedIp(unbracketed)) {
    throw new AppError(
      "CIMD/JWKS IP is blocked by SSRF protection",
      400,
      "INVALID_CLIENT",
    );
  }

  return parsed;
}

export async function assertSafePublicHttpsUrl(
  rawUrl: string,
  resolveAll: DnsResolveAllFn = defaultDnsResolveAll,
): Promise<URL> {
  const parsed = assertSafePublicHttpsUrlSyntax(rawUrl);
  const unbracketed = unbracketHost(parsed.hostname);
  if (net.isIP(unbracketed)) {
    return parsed;
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await resolveAll(unbracketed);
  } catch {
    throw new AppError(
      `Failed to resolve CIMD/JWKS host '${parsed.hostname.toLowerCase()}'`,
      400,
      "INVALID_CLIENT",
    );
  }

  if (addresses.length === 0) {
    throw new AppError(
      "CIMD/JWKS host resolved to no addresses",
      400,
      "INVALID_CLIENT",
    );
  }

  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new AppError(
        "CIMD/JWKS host resolves to a private/reserved IP (blocked by SSRF protection)",
        400,
        "INVALID_CLIENT",
      );
    }
  }

  return parsed;
}

export function createSsrfLookup(
  resolveAll: DnsResolveAllFn = defaultDnsResolveAll,
): net.LookupFunction {
  return (hostname, options, callback) => {
    const unbracketed = unbracketHost(hostname);
    const wantsAll = typeof options === "object" && Boolean(options?.all);
    const requestedFamily =
      typeof options === "number" ? options : (options?.family ?? 0);

    const fail = (err: Error) => {
      if (wantsAll) {
        (
          callback as (
            error: NodeJS.ErrnoException | null,
            addresses: LookupAddress[],
          ) => void
        )(err as NodeJS.ErrnoException, []);
      } else {
        callback(err as NodeJS.ErrnoException, "", 4);
      }
    };

    const deliver = (matches: Array<{ address: string; family: number }>) => {
      const filtered =
        requestedFamily === 4 || requestedFamily === 6
          ? matches.filter((m) => m.family === requestedFamily)
          : matches;

      if (filtered.length === 0) {
        fail(
          new AppError(
            `No allowed IP address family found for '${unbracketed}'`,
            400,
            "UPSTREAM_DNS_ERROR",
          ),
        );
        return;
      }

      if (wantsAll) {
        (
          callback as (
            error: NodeJS.ErrnoException | null,
            addresses: LookupAddress[],
          ) => void
        )(null, filtered);
        return;
      }

      const first = filtered[0]!;
      callback(null, first.address, first.family);
    };

    if (isBlockedLocalHostname(unbracketed)) {
      fail(
        new AppError(
          "Target hostname points to a local/private host (blocked by SSRF protection)",
          400,
          "SSRF_BLOCKED",
        ),
      );
      return;
    }

    const literalFamily = net.isIP(unbracketed);
    if (literalFamily === 4 || literalFamily === 6) {
      if (isPrivateOrReservedIp(unbracketed)) {
        fail(
          new AppError(
            "Target IP is private/reserved (blocked by SSRF protection)",
            400,
            "SSRF_BLOCKED",
          ),
        );
        return;
      }
      deliver([{ address: unbracketed, family: literalFamily }]);
      return;
    }

    void resolveAll(unbracketed)
      .then((addresses) => {
        if (!addresses || addresses.length === 0) {
          fail(
            new AppError(
              `Failed to resolve hostname '${unbracketed}'`,
              400,
              "UPSTREAM_DNS_ERROR",
            ),
          );
          return;
        }
        if (addresses.some((a) => isPrivateOrReservedIp(a.address))) {
          fail(
            new AppError(
              "Target hostname resolves to a private/reserved IP address (blocked by SSRF protection)",
              400,
              "SSRF_BLOCKED",
            ),
          );
          return;
        }
        deliver(addresses);
      })
      .catch(() => {
        fail(
          new AppError(
            `Failed to resolve hostname '${unbracketed}'`,
            400,
            "UPSTREAM_DNS_ERROR",
          ),
        );
      });
  };
}

export function createSsrfProtectedAgent(
  resolveAll: DnsResolveAllFn = defaultDnsResolveAll,
): Agent {
  return new Agent({
    headersTimeout: 0,
    bodyTimeout: 0,
    connect: {
      lookup: createSsrfLookup(resolveAll),
    },
  });
}

let sharedSsrfAgent: Agent | null = null;

function getSharedSsrfAgent(): Agent {
  if (!sharedSsrfAgent) {
    sharedSsrfAgent = createSsrfProtectedAgent();
  }
  return sharedSsrfAgent;
}

export async function closeSsrfDispatcher(): Promise<void> {
  if (sharedSsrfAgent) {
    const agent = sharedSsrfAgent;
    sharedSsrfAgent = null;
    await agent.close().catch(() => {});
  }
}

function extractNestedAppError(err: unknown): AppError | null {
  let current: unknown = err;
  for (let depth = 0; depth < 6 && current; depth++) {
    if (current instanceof AppError) {
      return current;
    }
    if (typeof current === "object" && "cause" in current) {
      current = (current as { cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return null;
}

/**
 * Performs an HTTP(S) fetch pinned to DNS-validated public IPs via undici's
 * connect.lookup hook so DNS rebinding cannot redirect the TCP socket to
 * private, loopback, or link-local addresses.
 */
export async function ssrfSafeFetch(
  input: string | URL,
  init?: RequestInit,
  dispatcher?: Dispatcher,
): Promise<Response> {
  const headerEntries = init?.headers
    ? Array.from(new Headers(init.headers).entries())
    : undefined;

  const undiciInit: UndiciRequestInit = {
    method: init?.method,
    body: init?.body as UndiciRequestInit["body"],
    headers: headerEntries,
    signal: init?.signal ?? undefined,
    redirect: "error",
    dispatcher: dispatcher ?? getSharedSsrfAgent(),
  };

  try {
    const res = await undiciFetch(input, undiciInit);
    return res as unknown as Response;
  } catch (err) {
    const appErr = extractNestedAppError(err);
    if (appErr) {
      throw appErr;
    }
    throw err;
  }
}
