import path from "node:path";
import {
  Client as SshClient,
  type ConnectConfig,
  type SFTPWrapper,
} from "ssh2";
import { ServerAuthType } from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { constantTimeEqual } from "../../../common/crypto/index.js";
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

export interface SshDriverConfig {
  host: string;
  port: number;
  username: string;
  authType: ServerAuthType;
  credential?: string;
  passphrase?: string;
  hostKeyFingerprint?: string | null;
  onHostKeyLearned?: (fingerprint: string) => void;
}

function shellEscape(arg: string): string {
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

const MAX_SFTP_SYMLINK_DEPTH = 40;

export interface SftpRealPathLike {
  realpath(
    path: string,
    callback: (err: Error | undefined, absPath: string) => void,
  ): void;
  lstat(
    path: string,
    callback: (
      err: Error | undefined,
      stats: { isSymbolicLink(): boolean },
    ) => void,
  ): void;
  readlink(
    path: string,
    callback: (err: Error | undefined, target: string) => void,
  ): void;
}

function isSftpNotFoundError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: unknown }).code;
  if (code === 2 || code === "ENOENT" || code === "ENOTDIR") {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return /no such file|not a directory/i.test(msg);
}

function sftpRealpath(sftp: SftpRealPathLike, p: string): Promise<string> {
  return new Promise((resolve, reject) => {
    sftp.realpath(p, (err, absPath) => {
      if (err) reject(err);
      else resolve(absPath);
    });
  });
}

function sftpLstat(
  sftp: SftpRealPathLike,
  p: string,
): Promise<{ isSymbolicLink(): boolean }> {
  return new Promise((resolve, reject) => {
    sftp.lstat(p, (err, stats) => {
      if (err) reject(err);
      else resolve(stats);
    });
  });
}

function sftpReadlink(sftp: SftpRealPathLike, p: string): Promise<string> {
  return new Promise((resolve, reject) => {
    sftp.readlink(p, (err, target) => {
      if (err) reject(err);
      else resolve(target);
    });
  });
}

/**
 * Resolves a remote POSIX path canonically over SFTP without invoking a remote
 * shell. Follows existing and dangling symlinks when `followFinalSymlink` is
 * true, or resolves only parent directories when false (for unlink/rename).
 */
export async function resolveSftpCanonicalPath(
  sftp: SftpRealPathLike,
  inputPath: string,
  followFinalSymlink = true,
  depth = 0,
): Promise<string> {
  if (depth > MAX_SFTP_SYMLINK_DEPTH) {
    throw new Error(
      `Too many levels of symbolic links while resolving '${inputPath}'`,
    );
  }

  let expanded = inputPath.trim();
  if (!expanded) return "/";
  if (expanded === "~" || expanded.startsWith("~/")) {
    const homeDir = await sftpRealpath(sftp, ".");
    expanded =
      expanded === "~"
        ? homeDir
        : path.posix.join(homeDir, expanded.slice(2));
  } else if (!expanded.startsWith("/")) {
    const homeDir = await sftpRealpath(sftp, ".");
    expanded = path.posix.resolve(homeDir, expanded);
  }

  const rawNorm = path.posix.normalize(expanded);
  const normalized =
    rawNorm.length > 1 ? rawNorm.replace(/\/+$/, "") : rawNorm;

  if (!followFinalSymlink) {
    const parent = path.posix.dirname(normalized);
    if (parent === normalized) {
      return normalized;
    }
    const canonicalParent = await resolveSftpCanonicalPath(
      sftp,
      parent,
      true,
      depth + 1,
    );
    return path.posix.join(canonicalParent, path.posix.basename(normalized));
  }

  try {
    const resolved = await sftpRealpath(sftp, normalized);
    // Double-check lstat in case a non-standard SFTP server returns a lexical symlink
    try {
      const stat = await sftpLstat(sftp, resolved);
      if (stat.isSymbolicLink()) {
        const linkTarget = await sftpReadlink(sftp, resolved);
        let nextPath: string;
        if (linkTarget.startsWith("/")) {
          nextPath = linkTarget;
        } else {
          const parent = path.posix.dirname(resolved);
          const canonicalParent =
            parent === resolved
              ? resolved
              : await resolveSftpCanonicalPath(sftp, parent, true, depth + 1);
          nextPath = path.posix.resolve(canonicalParent, linkTarget);
        }
        return resolveSftpCanonicalPath(sftp, nextPath, true, depth + 1);
      }
    } catch (lstatErr) {
      if (!isSftpNotFoundError(lstatErr)) {
        throw lstatErr;
      }
    }
    return resolved;
  } catch (err) {
    if (!isSftpNotFoundError(err)) {
      throw err;
    }
  }

  // Target does not exist or is a dangling symlink — check lstat first
  try {
    const stat = await sftpLstat(sftp, normalized);
    if (stat.isSymbolicLink()) {
      const linkTarget = await sftpReadlink(sftp, normalized);
      let nextPath: string;
      if (linkTarget.startsWith("/")) {
        nextPath = linkTarget;
      } else {
        const parent = path.posix.dirname(normalized);
        const canonicalParent =
          parent === normalized
            ? normalized
            : await resolveSftpCanonicalPath(sftp, parent, true, depth + 1);
        nextPath = path.posix.resolve(canonicalParent, linkTarget);
      }
      return resolveSftpCanonicalPath(sftp, nextPath, true, depth + 1);
    }
  } catch (err) {
    if (!isSftpNotFoundError(err)) {
      throw err;
    }
  }

  // Non-existent leaf: resolve parent canonically and re-append leaf
  const parent = path.posix.dirname(normalized);
  if (parent === normalized) {
    return normalized;
  }
  const canonicalParent = await resolveSftpCanonicalPath(
    sftp,
    parent,
    true,
    depth + 1,
  );
  return path.posix.join(canonicalParent, path.posix.basename(normalized));
}

/**
 * Pure-SFTP raw-byte file read helper with upfront size validation and streaming cap.
 */
export function readSftpFileBuffer(
  sftp: Pick<SFTPWrapper, "stat" | "createReadStream">,
  filePath: string,
  maxBytes = 25 * 1024 * 1024,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    sftp.stat(filePath, (statErr, stats) => {
      if (statErr) {
        const sftpCode = (statErr as { code?: number | string }).code;
        if (
          sftpCode === 2 ||
          sftpCode === "ENOENT" ||
          /no such file/i.test(statErr.message)
        ) {
          const notFound = new Error(
            `ENOENT: no such file '${filePath}'`,
          ) as NodeJS.ErrnoException;
          notFound.code = "ENOENT";
          reject(notFound);
          return;
        }
        reject(statErr);
        return;
      }

      if (stats.isDirectory()) {
        const dirErr = new Error(
          `Path '${filePath}' is a directory`,
        ) as NodeJS.ErrnoException;
        dirErr.code = "EISDIR";
        reject(dirErr);
        return;
      }

      if (stats.size > maxBytes) {
        const sizeErr = new Error(
          `File '${filePath}' (${stats.size} bytes) exceeds maximum limit (${maxBytes} bytes).`,
        ) as NodeJS.ErrnoException;
        sizeErr.code = "FILE_TOO_LARGE";
        reject(sizeErr);
        return;
      }

      const stream = sftp.createReadStream(filePath);
      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;

      stream.on("data", (chunk: Buffer) => {
        if (settled) return;
        total += chunk.length;
        if (total > maxBytes) {
          settled = true;
          stream.destroy();
          const sizeErr = new Error(
            `File '${filePath}' exceeds maximum limit (${maxBytes} bytes).`,
          ) as NodeJS.ErrnoException;
          sizeErr.code = "FILE_TOO_LARGE";
          reject(sizeErr);
          return;
        }
        chunks.push(chunk);
      });
      stream.on("error", (streamErr: Error) => {
        if (settled) return;
        settled = true;
        reject(streamErr);
      });
      stream.on("close", () => {
        if (settled) return;
        settled = true;
        resolve(Buffer.concat(chunks));
      });
    });
  });
}

/**
 * Pure-SFTP recursive mkdir helper (equivalent to `mkdir -p`) without shell execution.
 */
export async function ensureSftpDir(
  sftp: Pick<SFTPWrapper, "stat" | "mkdir">,
  dirPath: string,
): Promise<void> {
  const normalized = path.posix.normalize(dirPath);
  if (!normalized || normalized === "/" || normalized === ".") {
    return;
  }

  const statDir = (target: string) =>
    new Promise<{ exists: boolean; isDir: boolean }>((resolve) => {
      sftp.stat(target, (err, stats) => {
        if (err || !stats) {
          resolve({ exists: false, isDir: false });
          return;
        }
        resolve({ exists: true, isDir: stats.isDirectory() });
      });
    });

  const current = await statDir(normalized);
  if (current.exists) {
    if (!current.isDir) {
      throw new Error(
        `Cannot create directory '${normalized}': path exists and is not a directory`,
      );
    }
    return;
  }

  const parent = path.posix.dirname(normalized);
  if (parent !== normalized) {
    await ensureSftpDir(sftp, parent);
  }

  const mkdirErr = await new Promise<Error | null | undefined>((resolve) => {
    sftp.mkdir(normalized, (err) => resolve(err));
  });
  if (mkdirErr) {
    const retryStat = await statDir(normalized);
    if (!retryStat.exists || !retryStat.isDir) {
      throw mkdirErr;
    }
  }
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

export class SshServerDriver implements ServerExecutor {
  constructor(private readonly cfg: SshDriverConfig) {}

  async resolveRealPath(
    targetPath: string,
    options?: ResolvePathOptions,
  ): Promise<string> {
    const client = await this.connect();
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          client.end();
          reject(err);
          return;
        }
        void resolveSftpCanonicalPath(
          sftp,
          targetPath,
          options?.followFinalSymlink ?? true,
        )
          .then((resolved) => {
            client.end();
            resolve(resolved);
          })
          .catch((resolveErr: unknown) => {
            client.end();
            reject(resolveErr);
          });
      });
    });
  }

  private connect(): Promise<SshClient> {
    return new Promise((resolve, reject) => {
      const client = new SshClient();
      const connectCfg: ConnectConfig = {
        host: this.cfg.host,
        port: this.cfg.port,
        username: this.cfg.username,
        readyTimeout: 15000,
        hostHash: "sha256",
        hostVerifier: (hashedKey: string) => {
          const normalized = hashedKey.trim();
          if (!this.cfg.hostKeyFingerprint) {
            this.cfg.onHostKeyLearned?.(normalized);
            return true;
          }
          return constantTimeEqual(
            normalized,
            this.cfg.hostKeyFingerprint.trim(),
          );
        },
      };

      if (this.cfg.authType === ServerAuthType.PRIVATE_KEY && this.cfg.credential) {
        connectCfg.privateKey = this.cfg.credential;
        if (this.cfg.passphrase) connectCfg.passphrase = this.cfg.passphrase;
      } else if (this.cfg.authType === ServerAuthType.PASSWORD && this.cfg.credential) {
        connectCfg.password = this.cfg.credential;
      }

      client
        .on("ready", () => resolve(client))
        .on("error", (err) => reject(err))
        .connect(connectCfg);
    });
  }

  async exec(
    command: string,
    options?: { cwd?: string; timeoutMs?: number },
  ): Promise<ExecResult> {
    const client = await this.connect();
    const timeoutMs = options?.timeoutMs ?? CONFIG.MCP.EXEC_TIMEOUT_MS;
    const maxBytes = CONFIG.MCP.MAX_OUTPUT_BYTES;
    const fullCommand = options?.cwd
      ? `cd ${shellEscape(options.cwd)} && ${command}`
      : command;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        client.end();
        reject(new Error(`SSH command timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      client.exec(fullCommand, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          client.end();
          reject(err);
          return;
        }

        let stdout = "";
        let stderr = "";
        let truncated = false;

        stream.on("data", (chunk: Buffer) => {
          if (stdout.length < maxBytes) stdout += chunk.toString("utf8");
          else truncated = true;
        });

        stream.stderr.on("data", (chunk: Buffer) => {
          if (stderr.length < maxBytes) stderr += chunk.toString("utf8");
          else truncated = true;
        });

        stream.on("close", (code: number | null) => {
          clearTimeout(timer);
          client.end();
          if (truncated) stdout += "\n...[output truncated]";
          resolve({ stdout, stderr, exitCode: code ?? 0 });
        });
      });
    });
  }

  startBackgroundExec(
    command: string,
    options: { cwd?: string; timeoutMs?: number },
    callbacks: BackgroundExecCallbacks,
  ): BackgroundExecHandle {
    let cancelled = false;
    let finished = false;
    let activeClient: SshClient | null = null;
    let activeStream: { signal?: (sig: string) => void; close?: () => void } | null = null;

    const fullCommand = options.cwd
      ? `cd ${shellEscape(options.cwd)} && ${command}`
      : command;

    this.connect()
      .then((client) => {
        if (cancelled) {
          client.end();
          return;
        }
        activeClient = client;
        client.exec(fullCommand, (err, stream) => {
          if (err) {
            finished = true;
            client.end();
            callbacks.onError(err);
            return;
          }
          activeStream = stream as unknown as {
            signal?: (sig: string) => void;
            close?: () => void;
          };

          stream.on("data", (chunk: Buffer) => {
            callbacks.onStdout(chunk.toString("utf8"));
          });

          stream.stderr.on("data", (chunk: Buffer) => {
            callbacks.onStderr(chunk.toString("utf8"));
          });

          stream.on("close", (code: number | null) => {
            if (finished) return;
            finished = true;
            client.end();
            callbacks.onExit(code ?? 0);
          });
        });
      })
      .catch((err: unknown) => {
        if (finished || cancelled) return;
        finished = true;
        callbacks.onError(err instanceof Error ? err : new Error(String(err)));
      });

    return {
      cancel: () => {
        cancelled = true;
        if (finished) return;
        finished = true;
        try {
          activeStream?.signal?.("TERM");
          activeStream?.close?.();
        } catch {
          // ignore
        }
        try {
          activeClient?.end();
        } catch {
          // ignore
        }
      },
    };
  }

  private async readFullFileSftp(filePath: string, maxBytes: number): Promise<{
    content: string;
    truncated: boolean;
  }> {
    const client = await this.connect();
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          client.end();
          reject(err);
          return;
        }
        const stream = sftp.createReadStream(filePath);
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        stream.on("data", (chunk: Buffer) => {
          if (total < maxBytes) {
            chunks.push(chunk);
            total += chunk.length;
          } else {
            truncated = true;
            stream.destroy();
          }
        });
        stream.on("error", (streamErr: Error) => {
          client.end();
          reject(streamErr);
        });
        stream.on("close", () => {
          client.end();
          const content = Buffer.concat(chunks)
            .subarray(0, maxBytes)
            .toString("utf8");
          resolve({ content, truncated });
        });
      });
    });
  }

  async readFile(filePath: string, options?: ReadFileOptions): Promise<string> {
    if (options?.tailLines !== undefined) {
      const n = Math.max(1, Math.min(options.tailLines, 5000));
      const res = await this.exec(`tail -n ${n} -- ${shellEscape(filePath)}`);
      if (res.exitCode !== 0) {
        throw new Error(res.stderr.trim() || `Failed to tail '${filePath}'`);
      }
      if (!options.lineNumbers) return res.stdout;
      const lines = res.stdout.split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      return lines.map((line, i) => `${i + 1}: ${line}`).join("\n");
    }

    if (options?.startLine !== undefined || options?.endLine !== undefined) {
      const start = Math.max(1, options.startLine ?? 1);
      const end = options.endLine ? Math.max(start, options.endLine) : start + 499;
      const res = await this.exec(
        `sed -n '${start},${end}p' -- ${shellEscape(filePath)}`,
      );
      if (res.exitCode !== 0) {
        throw new Error(res.stderr.trim() || `Failed to read lines of '${filePath}'`);
      }
      if (!options.lineNumbers) return res.stdout;
      const lines = res.stdout.split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      return lines.map((line, idx) => `${start + idx}: ${line}`).join("\n");
    }

    const { content, truncated } = await this.readFullFileSftp(
      filePath,
      CONFIG.MCP.MAX_OUTPUT_BYTES,
    );
    const formatted = options?.lineNumbers
      ? content
          .split("\n")
          .map((l, idx) => `${idx + 1}: ${l}`)
          .join("\n")
      : content;
    return truncated ? `${formatted}\n...[file truncated]` : formatted;
  }

  async readFileBuffer(
    filePath: string,
    maxBytes = 25 * 1024 * 1024,
  ): Promise<Buffer> {
    const client = await this.connect();
    try {
      const sftp = await new Promise<SFTPWrapper>((resolve, reject) => {
        client.sftp((err, wrapper) => {
          if (err) reject(err);
          else resolve(wrapper);
        });
      });
      return await readSftpFileBuffer(sftp, filePath, maxBytes);
    } finally {
      client.end();
    }
  }

  async writeFile(filePath: string, content: string): Promise<void> {
    await this.writeFileBuffer(filePath, Buffer.from(content, "utf8"));
  }

  async writeFileBuffer(filePath: string, data: Buffer): Promise<void> {
    const client = await this.connect();
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          client.end();
          reject(err);
          return;
        }
        void ensureSftpDir(sftp, path.posix.dirname(filePath))
          .then(() => {
            const stream = sftp.createWriteStream(filePath);
            stream.on("error", (streamErr: Error) => {
              client.end();
              reject(streamErr);
            });
            stream.on("close", () => {
              client.end();
              resolve();
            });
            stream.end(data);
          })
          .catch((mkdirErr: unknown) => {
            client.end();
            reject(mkdirErr);
          });
      });
    });
  }

  async editFile(
    filePath: string,
    options: EditFileOptions,
  ): Promise<EditFileResult> {
    // Allow editing files up to 2MB safely via SFTP
    const maxEditBytes = 2 * 1024 * 1024;
    const { content, truncated } = await this.readFullFileSftp(
      filePath,
      maxEditBytes,
    );
    if (truncated) {
      throw new Error(
        `File '${filePath}' exceeds maximum safe edit size (${maxEditBytes} bytes).`,
      );
    }

    const bytesBefore = Buffer.byteLength(content, "utf8");
    const { updated, replacements } = applyEditToContent(content, options);
    await this.writeFile(filePath, updated);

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
    const trimmed = filePath.trim();
    if (trimmed === "/" || trimmed === "" || trimmed === ".") {
      throw new Error("Refusing to delete root or empty path");
    }

    if (options?.recursive) {
      const res = await this.exec(`rm -rf -- ${shellEscape(filePath)}`);
      if (res.exitCode !== 0) {
        throw new Error(res.stderr.trim() || `Failed to delete '${filePath}'`);
      }
      return;
    }

    const client = await this.connect();
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          client.end();
          reject(err);
          return;
        }
        sftp.unlink(filePath, (unlinkErr) => {
          client.end();
          if (unlinkErr) {
            reject(unlinkErr);
            return;
          }
          resolve();
        });
      });
    });
  }

  async moveFile(sourcePath: string, targetPath: string): Promise<void> {
    const client = await this.connect();
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          client.end();
          reject(err);
          return;
        }
        sftp.rename(sourcePath, targetPath, (renameErr) => {
          client.end();
          if (renameErr) {
            reject(renameErr);
            return;
          }
          resolve();
        });
      });
    });
  }

  async listDir(dirPath: string): Promise<DirEntryInfo[]> {
    const client = await this.connect();
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          client.end();
          reject(err);
          return;
        }
        sftp.readdir(dirPath, (readErr, list) => {
          client.end();
          if (readErr) {
            reject(readErr);
            return;
          }
          const entries: DirEntryInfo[] = list.map((item) => ({
            name: item.filename,
            type: item.longname.startsWith("d")
              ? "directory"
              : item.longname.startsWith("l")
                ? "symlink"
                : "file",
            size: item.attrs.size ?? 0,
            permissions:
              typeof item.attrs.mode === "number"
                ? (item.attrs.mode & 0o7777).toString(8).padStart(4, "0")
                : item.longname.slice(0, 10),
            modifiedAt: item.attrs.mtime
              ? new Date(item.attrs.mtime * 1000).toISOString()
              : undefined,
          }));
          resolve(entries.sort((a, b) => a.name.localeCompare(b.name)));
        });
      });
    });
  }

  async searchFiles(options: SearchFilesOptions): Promise<SearchFilesResult> {
    const maxResults = Math.max(1, Math.min(options.maxResults ?? 100, 500));
    const flags = [
      "-rnH",
      "--binary-files=without-match",
      "--exclude-dir=.git",
      "--exclude-dir=node_modules",
      options.regex ? "-E" : "-F",
    ];
    if (!options.caseSensitive) flags.push("-i");
    if (options.glob) flags.push(`--include=${shellEscape(options.glob)}`);

    const cmd = `grep ${flags.join(" ")} -e ${shellEscape(options.pattern)} -- ${shellEscape(options.path)} | head -n ${maxResults + 1}`;
    const res = await this.exec(cmd, { timeoutMs: 30_000 });
    if (res.exitCode !== 0 && res.exitCode !== 1 && !res.stdout) {
      throw new Error(res.stderr.trim() || `Remote grep failed (exit ${res.exitCode})`);
    }

    const matches: SearchMatch[] = [];
    let truncated = false;
    for (const line of res.stdout.split("\n")) {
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
    const typeFlag =
      options.type === "file"
        ? "-type f"
        : options.type === "directory"
          ? "-type d"
          : "";

    const cmd = `find ${shellEscape(options.path)} -maxdepth ${maxDepth} \\( -name .git -o -name node_modules \\) -prune -o ${typeFlag} -iname ${shellEscape(options.pattern)} -print 2>/dev/null | head -n ${maxResults + 1}`;
    const res = await this.exec(cmd, { timeoutMs: 30_000 });

    const lines = res.stdout
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    const truncated = lines.length > maxResults;
    return {
      paths: lines.slice(0, maxResults).sort(),
      truncated,
    };
  }

  async getSystemInfo(): Promise<SystemInfoResult> {
    const res = await this.exec(
      `DISTRO=$(. /etc/os-release 2>/dev/null && printf "%s" "\${PRETTY_NAME:-$NAME}" || true); printf "%s\\n" "$(hostname)" "$(uname -srm)" "$(uptime -p 2>/dev/null || uptime)" "$(free -h | awk '/^Mem:/ {print $7 " free / " $2 " total"}' 2>/dev/null || echo n/a)" "$(df -h / | tail -n 1)" "$(nproc 2>/dev/null || echo n/a)" "$DISTRO"`,
    );
    const lines = res.stdout.split("\n");
    const distro = (lines[6] || "").trim();
    return {
      hostname: (lines[0] || this.cfg.host).trim(),
      platform: distro || "linux (ssh)",
      kernel: (lines[1] || "unknown").trim(),
      uptime: (lines[2] || "unknown").trim(),
      memorySummary: (lines[3] || "n/a").trim(),
      diskSummary: (lines[4] || "n/a").trim(),
      cpuCores: `${(lines[5] || "n/a").trim()} cores`,
    };
  }
}
