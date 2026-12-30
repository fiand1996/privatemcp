import path from "node:path";
import type { ServerRecord } from "@repo/contracts";
import type {
  ResolvePathOptions,
  ServerExecutor,
} from "../drivers/server-driver.interface.js";

/**
 * Built-in destructive command patterns.
 *
 * IMPORTANT: Command pattern matching and per-server `blockedCommands` are
 * accident-prevention guardrails, NOT a security boundary or shell sandbox.
 * Arbitrary shell syntax inside `exec_command` / `exec_async` is NOT confined
 * by `allowedPaths` / `blockedPaths` (which apply only to structured file tools
 * and the `cwd` argument). Real isolation MUST be enforced at the OS level
 * (dedicated unprivileged SSH user, container boundaries, and omitting `mcp:exec`
 * when shell access is not required).
 */
const BUILTIN_DESTRUCTIVE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "filesystem formatting (mkfs)",
    regex: /\bmkfs(\.[a-z0-9]+)?\b/i,
  },
  {
    label: "filesystem/disk signature wipe (wipefs/blkdiscard/sgdisk --zap-all)",
    regex: /\b(wipefs|blkdiscard)\b|\bsgdisk\b[^\n]*--zap-all\b/i,
  },
  {
    label: "raw disk overwrite (dd of=/dev/...)",
    regex: /\bdd\b[^\n]*\bof=\/dev\/(sd|nvme|vd|hd|xvd|mmcblk|loop|dm-)[a-z0-9_-]*/i,
  },
  {
    label: "raw block device shred (shred /dev/...)",
    regex: /\bshred\b[^\n]*\/dev\/(sd|nvme|vd|hd|xvd|mmcblk|loop|dm-)[a-z0-9_-]*/i,
  },
  {
    label: "shell fork bomb",
    regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
  },
  {
    label: "direct block device redirection (> /dev/sd*)",
    regex: />\s*\/dev\/(sd|nvme|vd|hd|xvd|mmcblk|loop|dm-)[a-z0-9_-]*/i,
  },
];

const COMMAND_WRAPPERS = new Set([
  "sudo",
  "doas",
  "env",
  "command",
  "builtin",
  "exec",
  "nohup",
  "nice",
  "ionice",
  "time",
  "timeout",
]);

const WRAPPERS_WITH_VALUE_FLAGS: Record<string, Set<string>> = {
  sudo: new Set(["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"]),
  env: new Set(["-u", "-C", "-S"]),
  nice: new Set(["-n"]),
  ionice: new Set(["-c", "-n", "-p"]),
  timeout: new Set(["-k", "-s"]),
};

function splitShellSegments(command: string): string[][] {
  const segments: string[][] = [];
  let current: string[] = [];
  let token = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  const pushToken = () => {
    if (token.length > 0) {
      current.push(token);
      token = "";
    }
  };
  const pushSegment = () => {
    pushToken();
    if (current.length > 0) {
      segments.push(current);
      current = [];
    }
  };

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!;
    if (escaped) {
      token += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "$" && command[i + 1] === "(") {
        pushSegment();
        i += 1;
        continue;
      }
      if (
        ch === ";" ||
        ch === "\n" ||
        ch === "|" ||
        ch === "&" ||
        ch === "`" ||
        ch === ")"
      ) {
        pushSegment();
        continue;
      }
      if (/\s/.test(ch)) {
        pushToken();
        continue;
      }
    }
    token += ch;
  }
  pushSegment();
  return segments;
}

function unwrapCommandTokens(tokens: string[]): { bin: string; args: string[] } | null {
  let idx = 0;
  while (idx < tokens.length) {
    const raw = tokens[idx]!;
    // Skip leading shell variable assignments (e.g. FOO=1 rm -rf /)
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(raw)) {
      idx += 1;
      continue;
    }
    const base = path.posix.basename(raw.replace(/^\\+/, "")).toLowerCase();
    if (!COMMAND_WRAPPERS.has(base)) {
      return { bin: base, args: tokens.slice(idx + 1) };
    }
    idx += 1;
    const valFlags = WRAPPERS_WITH_VALUE_FLAGS[base];
    while (idx < tokens.length) {
      const next = tokens[idx]!;
      if (next === "--") {
        idx += 1;
        break;
      }
      if (base === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(next)) {
        idx += 1;
        continue;
      }
      if (base === "timeout" && !next.startsWith("-")) {
        // timeout DURATION command...
        idx += 1;
        break;
      }
      if (next.startsWith("-") && next.length > 1) {
        idx += 1;
        if (valFlags?.has(next) && idx < tokens.length) {
          idx += 1;
        }
        continue;
      }
      break;
    }
  }
  return null;
}

function isRootTarget(rawTarget: string): boolean {
  const cleaned = rawTarget.trim();
  if (!cleaned) return false;
  if (/^\/+\*?$/.test(cleaned)) return true;
  const normalized = path.posix.normalize(cleaned);
  return normalized === "/" || normalized === "/*";
}

const SHELL_INTERPRETERS = new Set(["sh", "bash", "dash", "zsh", "ash", "ksh"]);

function detectStructuredDestructiveCommand(
  command: string,
  depth = 0,
): string | null {
  if (depth > 3) return null;

  for (const seg of splitShellSegments(command)) {
    const parsed = unwrapCommandTokens(seg);
    if (!parsed) continue;

    // Handle `xargs ... rm ...` by re-parsing from the subcommand
    const candidates =
      parsed.bin === "xargs"
        ? (() => {
            const subIdx = parsed.args.findIndex((a) => !a.startsWith("-"));
            if (subIdx === -1) return [parsed];
            const inner = unwrapCommandTokens(parsed.args.slice(subIdx));
            return inner ? [parsed, inner] : [parsed];
          })()
        : [parsed];

    for (const cmd of candidates) {
      if (SHELL_INTERPRETERS.has(cmd.bin)) {
        for (let i = 0; i < cmd.args.length - 1; i += 1) {
          const arg = cmd.args[i]!;
          if (arg === "--") break;
          if (
            arg === "-c" ||
            (arg.startsWith("-") &&
              !arg.startsWith("--") &&
              arg.slice(1).includes("c"))
          ) {
            const nested = cmd.args[i + 1]!;
            const nestedHit = detectStructuredDestructiveCommand(
              nested,
              depth + 1,
            );
            if (nestedHit) return nestedHit;
            break;
          }
        }
      }

      if (cmd.bin === "rm") {
        let hasRecursive = false;
        let hasNoPreserveRoot = false;
        let endOfFlags = false;
        const targets: string[] = [];

        for (const arg of cmd.args) {
          if (!endOfFlags && arg === "--") {
            endOfFlags = true;
            continue;
          }
          if (!endOfFlags && arg.startsWith("--")) {
            if (arg === "--recursive") hasRecursive = true;
            if (arg === "--no-preserve-root") hasNoPreserveRoot = true;
            continue;
          }
          if (!endOfFlags && arg.startsWith("-") && arg.length > 1) {
            if (/[rR]/.test(arg.slice(1))) hasRecursive = true;
            continue;
          }
          targets.push(arg);
        }

        if ((hasRecursive || hasNoPreserveRoot) && targets.some(isRootTarget)) {
          return "recursive root deletion (rm on /)";
        }
      }

      if (cmd.bin === "find") {
        const searchRoots: string[] = [];
        let idx = 0;
        // Skip leading find option flags (-H, -L, -P, -O*, -D*)
        while (idx < cmd.args.length && cmd.args[idx]!.startsWith("-")) {
          const opt = cmd.args[idx]!;
          idx += opt === "-D" ? 2 : 1;
        }
        while (idx < cmd.args.length) {
          const arg = cmd.args[idx]!;
          if (
            arg.startsWith("-") ||
            arg === "(" ||
            arg === "!" ||
            arg === ","
          ) {
            break;
          }
          searchRoots.push(arg);
          idx += 1;
        }

        if (searchRoots.some(isRootTarget)) {
          const rest = cmd.args.slice(idx);
          if (rest.includes("-delete")) {
            return "destructive root find deletion (find / -delete)";
          }
          for (let j = 0; j < rest.length - 1; j += 1) {
            if (
              rest[j] === "-exec" ||
              rest[j] === "-execdir" ||
              rest[j] === "-ok"
            ) {
              const execBin = path.posix
                .basename(rest[j + 1]!.replace(/^\\+/, ""))
                .toLowerCase();
              if (execBin === "rm" || execBin === "shred") {
                return `destructive root find execution (find / -exec ${execBin})`;
              }
            }
          }
        }
      }

      if (cmd.bin === "chmod" || cmd.bin === "chown") {
        let hasRecursive = false;
        let endOfFlags = false;
        const positionals: string[] = [];
        for (const arg of cmd.args) {
          if (!endOfFlags && arg === "--") {
            endOfFlags = true;
            continue;
          }
          if (!endOfFlags && arg.startsWith("--")) {
            if (arg === "--recursive") hasRecursive = true;
            continue;
          }
          if (!endOfFlags && arg.startsWith("-") && arg.length > 1) {
            if (arg.slice(1).includes("R")) hasRecursive = true;
            continue;
          }
          positionals.push(arg);
        }
        // First positional is mode/owner; remaining positionals are target paths
        const targets = positionals.slice(1);
        if (hasRecursive && targets.some(isRootTarget)) {
          return `recursive root permission/ownership change (${cmd.bin} -R on /)`;
        }
      }
    }
  }
  return null;
}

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

  /**
   * Checks a shell command against accident-prevention guardrails.
   * Note: This is NOT a security boundary or shell sandbox, and path guardrails
   * (`allowedPaths` / `blockedPaths`) do not restrict shell expressions inside
   * `exec_command` / `exec_async`.
   */
  static assertCommandAllowed(server: ServerRecord, command: string): void {
    if (!server.guardrailsEnabled) return;

    const normalizedCmd = command.trim();

    // 1. Tokenized/structured destructive command checks
    const structuredHit = detectStructuredDestructiveCommand(normalizedCmd);
    if (structuredHit) {
      throw new Error(
        `Access denied by server guardrail: command blocked (${structuredHit}) on server '${server.name}'.`,
      );
    }

    // 2. Built-in regex destructive command blocks
    for (const rule of BUILTIN_DESTRUCTIVE_PATTERNS) {
      if (rule.regex.test(normalizedCmd)) {
        throw new Error(
          `Access denied by server guardrail: command blocked (${rule.label}) on server '${server.name}'.`,
        );
      }
    }

    // 3. Per-server custom blocked command rules (regex or substring)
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
