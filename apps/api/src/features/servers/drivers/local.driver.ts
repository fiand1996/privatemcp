import { spawn } from "node:child_process";
import { createReadStream, existsSync } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { CONFIG } from "../../../common/config/index.js";
import type {
  BackgroundExecCallbacks,
  BackgroundExecHandle,
  DirEntryInfo,
  EditFileOptions,
  EditFileResult,
  ExecResult,
  FindFilesOptions,
  FindFilesResult,
  ReadFileOptions,
  ResolvePathOptions,
  SearchFilesOptions,
  SearchFilesResult,
  SearchMatch,
  ServerExecutor,
  SystemInfoResult,
} from "./server-driver.interface.js";

const STRIPPED_ENV_KEYS = new Set([
  "JWT_SECRET",
  "ENCRYPTION_KEY",
  "OIDC_CLIENT_SECRET",
  "DATABASE_URL",
  "METRICS_API_KEY",
  "ADMIN_PASSWORD",
]);

const DEFAULT_IGNORED_DIRS = new Set([".git", "node_modules"]);
const MAX_SYMLINK_DEPTH = 40;

export async function resolveLocalCanonicalPath(
  inputPath: string,
  followFinalSymlink = true,
  depth = 0,
): Promise<string> {
  if (depth > MAX_SYMLINK_DEPTH) {
    throw new Error(
      `Too many levels of symbolic links while resolving '${inputPath}'`,
    );
  }

  let expanded = inputPath.trim();
  if (!expanded) return "/";
  if (expanded === "~") {
    expanded = os.homedir();
  } else if (expanded.startsWith("~/")) {
    expanded = path.join(os.homedir(), expanded.slice(2));
  }
  const normalized = path.resolve(expanded);

  if (!followFinalSymlink) {
    const parent = path.dirname(normalized);
    if (parent === normalized) {
      return normalized;
    }
    const canonicalParent = await resolveLocalCanonicalPath(
      parent,
      true,
      depth + 1,
    );
    return path.join(canonicalParent, path.basename(normalized));
  }

  try {
    return await fs.realpath(normalized);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") {
      throw err;
    }
  }

  // Target does not exist or is a dangling symlink — check lstat first
  try {
    const stat = await fs.lstat(normalized);
    if (stat.isSymbolicLink()) {
      const linkTarget = await fs.readlink(normalized);
      let nextPath: string;
      if (path.isAbsolute(linkTarget)) {
        nextPath = linkTarget;
      } else {
        const parent = path.dirname(normalized);
        const canonicalParent =
          parent === normalized
            ? normalized
            : await resolveLocalCanonicalPath(parent, true, depth + 1);
        nextPath = path.resolve(canonicalParent, linkTarget);
      }
      return resolveLocalCanonicalPath(nextPath, true, depth + 1);
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") {
      throw err;
    }
  }

  // Non-existent leaf: resolve parent canonically and re-append leaf
  const parent = path.dirname(normalized);
  if (parent === normalized) {
    return normalized;
  }
  const canonicalParent = await resolveLocalCanonicalPath(
    parent,
    true,
    depth + 1,
  );
  return path.join(canonicalParent, path.basename(normalized));
}

function getSanitizedChildEnv(): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (STRIPPED_ENV_KEYS.has(key)) continue;
    sanitized[key] = value;
  }
  return sanitized;
}

export function buildLocalSpawnOptions(
  cwd?: string,
  identity?: { uid?: number; gid?: number },
): {
  cwd: string;
  env: NodeJS.ProcessEnv;
  uid?: number;
  gid?: number;
} {
  const uid = identity !== undefined ? identity.uid : CONFIG.LOCAL_EXEC_UID;
  const gid = identity !== undefined ? identity.gid : CONFIG.LOCAL_EXEC_GID;
  const home = os.homedir();
  const defaultCwd =
    uid !== undefined
      ? os.tmpdir()
      : home && existsSync(home)
        ? home
        : os.tmpdir();

  const opts: {
    cwd: string;
    env: NodeJS.ProcessEnv;
    uid?: number;
    gid?: number;
  } = {
    cwd: cwd || defaultCwd,
    env: getSanitizedChildEnv(),
  };

  if (uid !== undefined) opts.uid = uid;
  if (gid !== undefined) opts.gid = gid;
  return opts;
}

function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

function spawnArgs(
  bin: string,
  args: string[],
  timeoutMs = 30_000,
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  const maxBytes = CONFIG.MCP.MAX_OUTPUT_BYTES;
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      ...buildLocalSpawnOptions(),
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`Process '${bin}' timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdout.length < maxBytes) stdout += chunk.toString("utf8");
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (stderr.length < maxBytes) stderr += chunk.toString("utf8");
    });

    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ stdout, stderr, exitCode: code ?? 0 });
    });
  });
}

function applyEditToContent(
  content: string,
  options: EditFileOptions,
): { updated: string; replacements: number } {
  if (!options.oldText) {
    throw new Error("old_text must not be empty");
  }

  let count = 0;
  let pos = 0;
  while (true) {
    const idx = content.indexOf(options.oldText, pos);
    if (idx === -1) break;
    count += 1;
    pos = idx + options.oldText.length;
  }

  if (count === 0) {
    throw new Error("old_text was not found in file");
  }

  if (count > 1 && !options.replaceAll) {
    throw new Error(
      `old_text matched ${count} occurrences. Provide more surrounding context to make it unique, or set replace_all: true.`,
    );
  }

  const updated = options.replaceAll
    ? content.split(options.oldText).join(options.newText)
    : content.replace(options.oldText, () => options.newText);

  return { updated, replacements: options.replaceAll ? count : 1 };
}

export class LocalServerDriver implements ServerExecutor {
  async resolveRealPath(
    targetPath: string,
    options?: ResolvePathOptions,
  ): Promise<string> {
    return resolveLocalCanonicalPath(
      targetPath,
      options?.followFinalSymlink ?? true,
    );
  }

  async exec(
    command: string,
    options?: { cwd?: string; timeoutMs?: number },
  ): Promise<ExecResult> {
    const timeoutMs = options?.timeoutMs ?? CONFIG.MCP.EXEC_TIMEOUT_MS;
    const maxBytes = CONFIG.MCP.MAX_OUTPUT_BYTES;

    return new Promise((resolve, reject) => {
      const child = spawn(
        "/bin/bash",
        ["-lc", command],
        buildLocalSpawnOptions(options?.cwd),
      );

      let stdout = "";
      let stderr = "";
      let truncated = false;

      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error(`Command timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      child.stdout.on("data", (chunk: Buffer) => {
        if (stdout.length < maxBytes) stdout += chunk.toString("utf8");
        else truncated = true;
      });

      child.stderr.on("data", (chunk: Buffer) => {
        if (stderr.length < maxBytes) stderr += chunk.toString("utf8");
        else truncated = true;
      });

      child.on("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });

      child.on("close", (code) => {
        clearTimeout(timer);
        if (truncated) stdout += "\n...[output truncated]";
        resolve({ stdout, stderr, exitCode: code ?? 0 });
      });
    });
  }

  startBackgroundExec(
    command: string,
    options: { cwd?: string; timeoutMs?: number },
    callbacks: BackgroundExecCallbacks,
  ): BackgroundExecHandle {
    const child = spawn(
      "/bin/bash",
      ["-lc", command],
      buildLocalSpawnOptions(options.cwd),
    );

    let finished = false;
    let killEscalation: NodeJS.Timeout | null = null;

    child.stdout.on("data", (chunk: Buffer) => {
      callbacks.onStdout(chunk.toString("utf8"));
    });

    child.stderr.on("data", (chunk: Buffer) => {
      callbacks.onStderr(chunk.toString("utf8"));
    });

    child.on("error", (err) => {
      if (finished) return;
      finished = true;
      if (killEscalation) clearTimeout(killEscalation);
      callbacks.onError(err);
    });

    child.on("close", (code) => {
      if (finished) return;
      finished = true;
      if (killEscalation) clearTimeout(killEscalation);
      callbacks.onExit(code ?? 0);
    });

    return {
      cancel: () => {
        if (finished) return;
        try {
          child.kill("SIGTERM");
          killEscalation = setTimeout(() => {
            if (!finished) {
              try {
                child.kill("SIGKILL");
              } catch {
                // ignore
              }
            }
          }, 2000);
          killEscalation.unref();
        } catch {
          // ignore
        }
      },
    };
  }

  async readFile(filePath: string, options?: ReadFileOptions): Promise<string> {
    const maxBytes = CONFIG.MCP.MAX_OUTPUT_BYTES;

    // Fast path for tail_lines using native `tail` (safe array args, handles huge logs)
    if (options?.tailLines !== undefined) {
      const n = Math.max(1, Math.min(options.tailLines, 5000));
      const res = await spawnArgs("tail", ["-n", String(n), "--", filePath]);
      if (res.exitCode !== 0) {
        throw new Error(res.stderr.trim() || `Failed to tail '${filePath}'`);
      }
      if (!options.lineNumbers) return res.stdout;
      const lines = res.stdout.split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      return lines.map((line, i) => `${i + 1}: ${line}`).join("\n");
    }

    // Line-range streaming (avoids loading huge files into RAM)
    if (options?.startLine !== undefined || options?.endLine !== undefined) {
      const start = Math.max(1, options.startLine ?? 1);
      const end = options.endLine ? Math.max(start, options.endLine) : start + 499;

      return new Promise((resolve, reject) => {
        const stream = createReadStream(filePath, { encoding: "utf8" });
        const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
        const out: string[] = [];
        let lineNum = 0;
        let bytes = 0;
        let truncated = false;

        stream.on("error", (err) => {
          rl.close();
          reject(err);
        });

        rl.on("line", (line) => {
          lineNum += 1;
          if (lineNum < start) return;
          if (lineNum > end) {
            rl.close();
            stream.destroy();
            return;
          }
          const formatted = options.lineNumbers ? `${lineNum}: ${line}` : line;
          if (bytes + formatted.length + 1 > maxBytes) {
            truncated = true;
            rl.close();
            stream.destroy();
            return;
          }
          out.push(formatted);
          bytes += formatted.length + 1;
        });

        rl.on("close", () => {
          const text = out.join("\n");
          resolve(truncated ? `${text}\n...[output truncated]` : text);
        });
      });
    }

    const buf = await fs.readFile(filePath);
    const truncated = buf.length > maxBytes;
    const raw = (truncated ? buf.subarray(0, maxBytes) : buf).toString("utf8");
    const text = options?.lineNumbers
      ? raw
          .split("\n")
          .map((l, idx) => `${idx + 1}: ${l}`)
          .join("\n")
      : raw;
    return truncated ? `${text}\n...[file truncated]` : text;
  }

  async readFileBuffer(
    filePath: string,
    maxBytes = 25 * 1024 * 1024,
  ): Promise<Buffer> {
    const stat = await fs.stat(filePath);
    if (stat.isDirectory()) {
      const err = new Error(
        `Path '${filePath}' is a directory`,
      ) as NodeJS.ErrnoException;
      err.code = "EISDIR";
      throw err;
    }
    if (stat.size > maxBytes) {
      const err = new Error(
        `File '${filePath}' (${stat.size} bytes) exceeds maximum limit (${maxBytes} bytes).`,
      ) as NodeJS.ErrnoException;
      err.code = "FILE_TOO_LARGE";
      throw err;
    }
    const buf = await fs.readFile(filePath);
    if (buf.length > maxBytes) {
      const err = new Error(
        `File '${filePath}' (${buf.length} bytes) exceeds maximum limit (${maxBytes} bytes).`,
      ) as NodeJS.ErrnoException;
      err.code = "FILE_TOO_LARGE";
      throw err;
    }
    return buf;
  }

  async writeFile(filePath: string, content: string): Promise<void> {
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    await fs.writeFile(filePath, content, "utf8");
  }

  async writeFileBuffer(filePath: string, data: Buffer): Promise<void> {
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    await fs.writeFile(filePath, data);
  }

  async editFile(
    filePath: string,
    options: EditFileOptions,
  ): Promise<EditFileResult> {
    const existing = await fs.readFile(filePath, "utf8");
    const bytesBefore = Buffer.byteLength(existing, "utf8");
    const { updated, replacements } = applyEditToContent(existing, options);
    await fs.writeFile(filePath, updated, "utf8");
    return {
      ok: true,
      path: filePath,
      replacements,
      bytesBefore,
      bytesAfter: Buffer.byteLength(updated, "utf8"),
    };
  }

  async deleteFile(
    filePath: string,
    options?: { recursive?: boolean },
  ): Promise<void> {
    const normalized = path.posix.normalize(filePath.trim());
    if (normalized === "/" || normalized === "" || normalized === ".") {
      throw new Error("Refusing to delete root or empty path");
    }
    const stat = await fs.lstat(filePath);
    if (stat.isDirectory()) {
      if (!options?.recursive) {
        throw new Error(
          `Path '${filePath}' is a directory. Set recursive: true to delete directories.`,
        );
      }
      await fs.rm(filePath, { recursive: true, force: false });
      return;
    }
    await fs.unlink(filePath);
  }

  async moveFile(sourcePath: string, targetPath: string): Promise<void> {
    await fs.mkdir(path.dirname(targetPath), { recursive: true });
    await fs.rename(sourcePath, targetPath);
  }

  async listDir(dirPath: string): Promise<DirEntryInfo[]> {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    const results: DirEntryInfo[] = [];

    for (const entry of entries) {
      let size = 0;
      let permissions: string | undefined;
      let modifiedAt: string | undefined;
      try {
        const stat = await fs.lstat(path.join(dirPath, entry.name));
        size = stat.size;
        permissions = (stat.mode & 0o7777).toString(8).padStart(4, "0");
        modifiedAt = stat.mtime.toISOString();
      } catch {
        // ignore unreadable entries
      }
      results.push({
        name: entry.name,
        type: entry.isDirectory()
          ? "directory"
          : entry.isFile()
            ? "file"
            : entry.isSymbolicLink()
              ? "symlink"
              : "other",
        size,
        permissions,
        modifiedAt,
      });
    }

    return results.sort((a, b) => a.name.localeCompare(b.name));
  }

  async searchFiles(options: SearchFilesOptions): Promise<SearchFilesResult> {
    const maxResults = Math.max(1, Math.min(options.maxResults ?? 100, 500));
    const grepArgs = [
      "-rnH",
      "--binary-files=without-match",
      "--exclude-dir=.git",
      "--exclude-dir=node_modules",
      options.regex ? "-E" : "-F",
    ];
    if (!options.caseSensitive) grepArgs.push("-i");
    if (options.glob) grepArgs.push(`--include=${options.glob}`);
    grepArgs.push("-e", options.pattern, "--", options.path);

    const res = await spawnArgs("grep", grepArgs, 30_000);
    // grep exit code 1 means "no matches found"
    if (res.exitCode !== 0 && res.exitCode !== 1) {
      throw new Error(res.stderr.trim() || `grep failed with exit code ${res.exitCode}`);
    }

    const matches: SearchMatch[] = [];
    let truncated = false;
    const lines = res.stdout.split("\n");
    for (const line of lines) {
      if (!line) continue;
      const firstColon = line.indexOf(":");
      const secondColon = firstColon !== -1 ? line.indexOf(":", firstColon + 1) : -1;
      if (firstColon === -1 || secondColon === -1) continue;
      if (matches.length >= maxResults) {
        truncated = true;
        break;
      }
      const file = line.slice(0, firstColon);
      const lineNum = Number.parseInt(line.slice(firstColon + 1, secondColon), 10);
      const text = line.slice(secondColon + 1);
      matches.push({
        file,
        line: Number.isFinite(lineNum) ? lineNum : 0,
        text: text.length > 400 ? `${text.slice(0, 400)}...` : text,
      });
    }

    return { matches, truncated };
  }

  async findFiles(options: FindFilesOptions): Promise<FindFilesResult> {
    const maxDepth = Math.max(1, Math.min(options.maxDepth ?? 6, 20));
    const maxResults = Math.max(1, Math.min(options.maxResults ?? 100, 500));
    const typeFilter = options.type ?? "all";
    const matcher = globToRegExp(options.pattern);

    const paths: string[] = [];
    let truncated = false;

    const walk = async (dir: string, depth: number): Promise<void> => {
      if (depth > maxDepth || truncated) return;
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (truncated) return;
        if (entry.isDirectory() && DEFAULT_IGNORED_DIRS.has(entry.name)) {
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        const matchesType =
          typeFilter === "all" ||
          (typeFilter === "file" && entry.isFile()) ||
          (typeFilter === "directory" && entry.isDirectory());

        if (matchesType && matcher.test(entry.name)) {
          if (paths.length >= maxResults) {
            truncated = true;
            return;
          }
          paths.push(fullPath);
        }

        if (entry.isDirectory() && depth < maxDepth) {
          await walk(fullPath, depth + 1);
        }
      }
    };

    await walk(options.path, 1);
    return { paths: paths.sort(), truncated };
  }

  async getSystemInfo(): Promise<SystemInfoResult> {
    const [unameRes, dfRes, osReleaseRaw] = await Promise.all([
      this.exec("uname -srm").catch(() => ({
        stdout: os.release(),
        stderr: "",
        exitCode: 0,
      })),
      this.exec("df -h / | tail -n 1").catch(() => ({
        stdout: "n/a",
        stderr: "",
        exitCode: 0,
      })),
      fs.readFile("/etc/os-release", "utf8").catch(() => ""),
    ]);

    const distroMatch =
      osReleaseRaw.match(/^PRETTY_NAME=(?:"([^"]+)"|'([^']+)'|(.+))$/m) ??
      osReleaseRaw.match(/^NAME=(?:"([^"]+)"|'([^']+)'|(.+))$/m);
    const distro = (distroMatch?.[1] || distroMatch?.[2] || distroMatch?.[3] || "").trim();

    const totalMemGb = (os.totalmem() / 1024 ** 3).toFixed(1);
    const freeMemGb = (os.freemem() / 1024 ** 3).toFixed(1);
    const uptimeHours = (os.uptime() / 3600).toFixed(1);

    return {
      hostname: os.hostname(),
      platform: distro || `${os.platform()} ${os.arch()}`,
      kernel: unameRes.stdout.trim(),
      uptime: `${uptimeHours}h`,
      memorySummary: `${freeMemGb} GiB free / ${totalMemGb} GiB total`,
      diskSummary: dfRes.stdout.trim() || "n/a",
      cpuCores: `${os.cpus().length} cores`,
    };
  }
}
