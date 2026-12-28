import path from "node:path";
import type { ServerRecord } from "@repo/contracts";
import type {
  ResolvePathOptions,
  ServerExecutor,
} from "../drivers/server-driver.interface.js";

const BUILTIN_DESTRUCTIVE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "recursive root deletion (rm -rf /)",
    regex: /\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(--no-preserve-root\s+)?\/(\*|\s|$)/,
  },
  {
    label: "filesystem formatting (mkfs)",
    regex: /\bmkfs(\.[a-z0-9]+)?\b/i,
  },
  {
    label: "raw disk overwrite (dd of=/dev/...)",
    regex: /\bdd\b[^\n]*\bof=\/dev\/(sd|nvme|vd|hd|xvd|mmcblk)[a-z0-9]*/i,
  },
  {
    label: "shell fork bomb",
    regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
  },
  {
    label: "direct block device redirection (> /dev/sd*)",
    regex: />\s*\/dev\/(sd|nvme|vd|hd|xvd)[a-z0-9]*/i,
  },
];

function normalizePosixPath(inputPath: string): string {
  const trimmed = inputPath.trim();
  if (!trimmed) return "/";
  if (trimmed.startsWith("~/")) {
    return trimmed;
  }
  return path.posix.normalize(trimmed);
}

function matchesPathRule(normalizedTarget: string, rule: string): boolean {
  const cleanRule = rule.trim();
  if (!cleanRule) return false;

  // Substring match for relative sensitive markers like "/.ssh/id_" or ".ssh/id_"
  if (!cleanRule.startsWith("/") && !cleanRule.startsWith("~")) {
    return normalizedTarget.includes(cleanRule);
  }

  // Match "/.ssh/..." anywhere under /root/.ssh or /home/<user>/.ssh
  if (cleanRule.startsWith("/.ssh/")) {
    return normalizedTarget.includes(cleanRule);
  }

  const normalizedRule = normalizePosixPath(cleanRule).replace(/\/+$/, "");
  if (normalizedRule === "") return true;

  return (
    normalizedTarget === normalizedRule ||
    normalizedTarget.startsWith(`${normalizedRule}/`)
  );
}

export class PolicyService {
  static assertPathAllowed(server: ServerRecord, targetPath: string): void {
    if (!server.guardrailsEnabled) return;

    const normalized = normalizePosixPath(targetPath);

    // 1. Check blocked paths first (denylist always wins)
    for (const blocked of server.blockedPaths) {
      if (matchesPathRule(normalized, blocked)) {
        throw new Error(
          `Access denied by server guardrail: path '${targetPath}' matches blocked rule '${blocked}' on server '${server.name}'.`,
        );
      }
    }

    // 2. If allowlist is configured (non-empty), target MUST match at least one allowed prefix
    if (server.allowedPaths.length > 0) {
      const ok = server.allowedPaths.some((allowed) =>
        matchesPathRule(normalized, allowed),
      );
      if (!ok) {
        throw new Error(
          `Access denied by server guardrail: path '${targetPath}' is outside allowed paths [${server.allowedPaths.join(", ")}] on server '${server.name}'.`,
        );
      }
    }
  }

  /**
   * Validates both the lexical target path and its canonical symlink-resolved
   * path against server guardrails, returning the resolved canonical path.
   */
  static async assertRealPathAllowed(
    server: ServerRecord,
    executor: Pick<ServerExecutor, "resolveRealPath">,
    targetPath: string,
    options?: ResolvePathOptions,
  ): Promise<string> {
    PolicyService.assertPathAllowed(server, targetPath);

    if (
      !server.guardrailsEnabled ||
      (server.allowedPaths.length === 0 && server.blockedPaths.length === 0)
    ) {
      return targetPath;
    }

    const resolved = await executor.resolveRealPath(targetPath, options);
    PolicyService.assertPathAllowed(server, resolved);
    return resolved;
  }

  static assertCommandAllowed(server: ServerRecord, command: string): void {
    if (!server.guardrailsEnabled) return;

    const normalizedCmd = command.trim();

    // 1. Built-in destructive command blocks
    for (const rule of BUILTIN_DESTRUCTIVE_PATTERNS) {
      if (rule.regex.test(normalizedCmd)) {
        throw new Error(
          `Access denied by server guardrail: command blocked (${rule.label}) on server '${server.name}'.`,
        );
      }
    }

    // 2. Per-server custom blocked command rules (regex or substring)
    for (const pattern of server.blockedCommands) {
      const trimmed = pattern.trim();
      if (!trimmed) continue;

      let matched = false;
      try {
        matched = new RegExp(trimmed, "i").test(normalizedCmd);
      } catch {
        matched = normalizedCmd.toLowerCase().includes(trimmed.toLowerCase());
      }

      if (matched) {
        throw new Error(
          `Access denied by server guardrail: command matches custom blocked pattern '${trimmed}' on server '${server.name}'.`,
        );
      }
    }
  }
}
