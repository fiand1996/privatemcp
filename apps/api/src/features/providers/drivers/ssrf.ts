import dns from "node:dns/promises";
import net from "node:net";
import { AppError } from "../../../common/errors/index.js";
import { isPrivateOrReservedIp } from "../../oauth/service/cimd.service.js";

export async function assertSafeUpstreamUrl(
  rawUrl: string,
  allowPrivateNetwork: boolean,
): Promise<URL> {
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
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new AppError(
      "Upstream URL points to a local/private host; enable 'Allow Private/LAN Network' if intended",
      400,
      "SSRF_BLOCKED",
    );
  }

  const unbracketed =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (net.isIP(unbracketed)) {
    if (isPrivateOrReservedIp(unbracketed)) {
      throw new AppError(
        "Upstream URL points to a private/reserved IP address; enable 'Allow Private/LAN Network' if intended",
        400,
        "SSRF_BLOCKED",
      );
    }
    return parsed;
  }

  let addresses: Array<{ address: string }>;
  try {
    addresses = await dns.lookup(unbracketed, { all: true });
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
