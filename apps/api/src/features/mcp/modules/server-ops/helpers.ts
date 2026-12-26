import type { VerifiedMcpToken } from "../../../oauth/service/oauth.service.js";

const SAFE_UNIT_RE = /^[a-zA-Z0-9@._:-]+$/;
const SAFE_CONTAINER_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;

export function assertSafeUnit(unit: string | undefined): string {
  if (!unit || !SAFE_UNIT_RE.test(unit)) {
    throw new Error(
      "Invalid systemd unit name. Allowed characters: letters, digits, @ . _ : -",
    );
  }
  return unit;
}

export function assertSafeContainer(container: string | undefined): string {
  if (!container || !SAFE_CONTAINER_RE.test(container)) {
    throw new Error(
      "Invalid Docker container/service name. Allowed characters: letters, digits, _ . -",
    );
  }
  return container;
}

export function assertServerAllowed(
  token: VerifiedMcpToken,
  serverId: string,
): void {
  if (!token.allowedServerIds.includes(serverId)) {
    throw new Error(
      `Access denied: server '${serverId}' was not authorized for this MCP credential. Call list_servers to inspect authorized servers.`,
    );
  }
}

export interface ParsedSystemdUnit {
  unit: string;
  load: string;
  active: string;
  sub: string;
  description: string;
}

export function parseSystemdListOutput(
  stdout: string,
  options?: { state?: string; pattern?: string; limit?: number },
): {
  total: number;
  matched: number;
  returned: number;
  units: ParsedSystemdUnit[];
} {
  const all: ParsedSystemdUnit[] = [];
  for (const rawLine of stdout.split("\n")) {
    const line = rawLine.replace(/^[\s●*]+/, "").trim();
    if (!line) continue;
    const match = line.match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/);
    if (!match) continue;
    all.push({
      unit: match[1],
      load: match[2],
      active: match[3],
      sub: match[4],
      description: match[5].trim(),
    });
  }

  let filtered = all;
  if (options?.state) {
    const st = options.state.toLowerCase();
    filtered = filtered.filter(
      (u) => u.active.toLowerCase() === st || u.sub.toLowerCase() === st,
    );
  }

  if (options?.pattern) {
    const pat = options.pattern.trim();
    if (pat.includes("*") || pat.includes("?")) {
      const re = new RegExp(
        `^${pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`,
        "i",
      );
      filtered = filtered.filter((u) => re.test(u.unit));
    } else {
      const lower = pat.toLowerCase();
      filtered = filtered.filter(
        (u) =>
          u.unit.toLowerCase().includes(lower) ||
          u.description.toLowerCase().includes(lower),
      );
    }
  }

  const limit = Math.max(1, Math.min(options?.limit ?? 50, 200));
  const units = filtered.slice(0, limit);
  return {
    total: all.length,
    matched: filtered.length,
    returned: units.length,
    units,
  };
}
