import { z } from "zod";
import { McpScope } from "@repo/contracts";
import { ServersService } from "../../../../servers/service/servers.service.js";
import { PolicyService } from "../../../../servers/service/policy.service.js";
import {
  MAX_SNAPSHOT_BYTES,
  RevisionsService,
} from "../../../../servers/service/revisions.service.js";
import type { ServerExecutor } from "../../../../servers/drivers/server-driver.interface.js";
import { defineTool } from "../../../core/define-module.js";
import { assertServerAllowed } from "../helpers.js";

function isNotFoundError(err: unknown): boolean {
  const code = (err as { code?: string | number } | null)?.code;
  if (code === "ENOENT" || code === 2) return true;
  const msg = err instanceof Error ? err.message : String(err);
  return /\bENOENT\b|no such file/i.test(msg);
}

function isDirectoryError(err: unknown): boolean {
  const code = (err as { code?: string | number } | null)?.code;
  if (code === "EISDIR") return true;
  const msg = err instanceof Error ? err.message : String(err);
  return /\bEISDIR\b|is a directory/i.test(msg);
}

function isFileTooLargeError(err: unknown): boolean {
  const code = (err as { code?: string | number } | null)?.code;
  if (code === "FILE_TOO_LARGE") return true;
  const msg = err instanceof Error ? err.message : String(err);
  return /exceeds maximum.*limit/i.test(msg);
}

async function capturePreMutationSnapshot(params: {
  serverId: string;
  resolvedPath: string;
  executor: Pick<ServerExecutor, "readFileBuffer">;
  operation: string;
  userId?: string | null;
  userName?: string | null;
  skipBackup: boolean;
  allowMissing: boolean;
  allowDirectory: boolean;
}): Promise<string | null> {
  if (params.skipBackup) {
    return null;
  }

  let rawBytes: Buffer;
  try {
    rawBytes = await params.executor.readFileBuffer(
      params.resolvedPath,
      MAX_SNAPSHOT_BYTES,
    );
  } catch (err: unknown) {
    if (isNotFoundError(err)) {
      if (params.allowMissing) return null;
      throw err;
    }
    if (isDirectoryError(err) && params.allowDirectory) {
      return null;
    }
    if (isFileTooLargeError(err)) {
      throw new Error(
        `Backup snapshot aborted: existing file '${params.resolvedPath}' exceeds the ${MAX_SNAPSHOT_BYTES}-byte snapshot limit. Re-run with skip_backup: true to proceed without a backup.`,
      );
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Backup snapshot failed for existing file '${params.resolvedPath}': ${msg}. Re-run with skip_backup: true to proceed without a backup.`,
    );
  }

  const revisionId = RevisionsService.createSnapshot({
    serverId: params.serverId,
    path: params.resolvedPath,
    previousContent: rawBytes,
    operation: params.operation,
    userId: params.userId,
    userName: params.userName,
  });

  if (!revisionId) {
    throw new Error(
      `Backup snapshot aborted: existing file '${params.resolvedPath}' exceeds the ${MAX_SNAPSHOT_BYTES}-byte snapshot limit. Re-run with skip_backup: true to proceed without a backup.`,
    );
  }

  return revisionId;
}

export const fileTools = [
  defineTool({
    name: "list_dir",
    title: "List Directory",
    description:
      "List files and directories at a path on an authorized server.",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().default("/").describe("Absolute directory path"),
    },
    exampleArgs: { server_id: "srv_local", path: "/etc" },
    handler: async ({ server_id, path }) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
      );
      return executor.listDir(resolvedPath);
    },
  }),

  defineTool({
    name: "find_files",
    title: "Find Files (Glob)",
    description:
      "Recursively find files or directories matching a filename glob pattern (e.g. '*.yml', '*.log').",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().describe("Root directory to search"),
      pattern: z.string().describe("Filename glob pattern (e.g. '*.yaml')"),
      type: z
        .enum(["all", "file", "directory"])
        .optional()
        .describe("Filter by entry type"),
      max_depth: z
        .number()
        .int()
        .min(1)
        .max(20)
        .optional()
        .describe("Maximum directory depth (default 6)"),
      max_results: z
        .number()
        .int()
        .min(1)
        .max(500)
        .optional()
        .describe("Maximum results to return (default 100)"),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/opt",
      pattern: "*.yml",
      type: "file",
    },
    handler: async ({
      server_id,
      path,
      pattern,
      type,
      max_depth,
      max_results,
    }) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
      );
      return executor.findFiles({
        path: resolvedPath,
        pattern,
        type,
        maxDepth: max_depth,
        maxResults: max_results,
      });
    },
  }),

  defineTool({
    name: "search_files",
    title: "Search File Contents (Grep)",
    description:
      "Search text or regex patterns in a single file or recursively under a directory on an authorized server.",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().describe("Directory or file path to search"),
      pattern: z.string().describe("Text or regex pattern to search for"),
      regex: z
        .boolean()
        .optional()
        .describe("Use extended regex (default false = literal string)"),
      case_sensitive: z
        .boolean()
        .optional()
        .describe("Case-sensitive match (default false)"),
      glob: z
        .string()
        .optional()
        .describe("Optional filename glob filter (e.g. '*.conf')"),
      max_results: z
        .number()
        .int()
        .min(1)
        .max(500)
        .optional()
        .describe("Maximum matches to return (default 100)"),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/etc/nginx",
      pattern: "proxy_pass",
      glob: "*.conf",
    },
    handler: async ({
      server_id,
      path,
      pattern,
      regex,
      case_sensitive,
      glob,
      max_results,
    }) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
      );
      return executor.searchFiles({
        path: resolvedPath,
        pattern,
        regex,
        caseSensitive: case_sensitive,
        glob,
        maxResults: max_results,
      });
    },
  }),

  defineTool({
    name: "read_file",
    title: "Read File (Full, Range, or Tail)",
    description:
      "Read a UTF-8 text file completely, by line range (start_line/end_line), or last N lines (tail_lines) for large log files.",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().describe("Absolute file path to read"),
      start_line: z
        .number()
        .int()
        .min(1)
        .optional()
        .describe("Optional 1-indexed start line"),
      end_line: z
        .number()
        .int()
        .min(1)
        .optional()
        .describe("Optional 1-indexed end line (inclusive)"),
      tail_lines: z
        .number()
        .int()
        .min(1)
        .max(5000)
        .optional()
        .describe("Read only the last N lines (ideal for large logs)"),
      line_numbers: z
        .boolean()
        .optional()
        .describe("Prefix lines with line numbers"),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/var/log/syslog",
      tail_lines: 100,
      line_numbers: true,
    },
    handler: async ({
      server_id,
      path,
      start_line,
      end_line,
      tail_lines,
      line_numbers,
    }) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
      );
      return executor.readFile(resolvedPath, {
        startLine: start_line,
        endLine: end_line,
        tailLines: tail_lines,
        lineNumbers: line_numbers,
      });
    },
  }),

  defineTool({
    name: "edit_file",
    title: "Edit File (Search & Replace)",
    description:
      "Replace an exact text block in a file without rewriting the entire file (requires mcp:write).",
    requiredScope: McpScope.WRITE,
    readonlyAvailable: false,
    risk: "medium",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().describe("Absolute file path to edit"),
      old_text: z.string().min(1).describe("Exact text block to find"),
      new_text: z.string().describe("Replacement text block"),
      replace_all: z
        .boolean()
        .optional()
        .describe(
          "Replace all occurrences (default false = require unique match)",
        ),
      skip_backup: z
        .boolean()
        .optional()
        .describe(
          "Explicitly allow proceeding without a backup snapshot if the existing file exceeds 512 KiB or cannot be snapshotted (default false)",
        ),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/etc/nginx/sites-available/app.conf",
      old_text: "proxy_pass http://127.0.0.1:3000;",
      new_text: "proxy_pass http://127.0.0.1:3400;",
    },
    auditMeta: ({
      server_id,
      path,
      old_text,
      new_text,
      replace_all,
      skip_backup,
    }) => ({
      serverId: server_id,
      args: {
        server_id,
        path,
        oldTextLength: old_text.length,
        newTextLength: new_text.length,
        replace_all: Boolean(replace_all),
        skip_backup: Boolean(skip_backup),
      },
    }),
    handler: async (
      { server_id, path, old_text, new_text, replace_all, skip_backup },
      ctx,
    ) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
      );
      const revisionId = await capturePreMutationSnapshot({
        serverId: server_id,
        resolvedPath,
        executor,
        operation: "edit_file",
        userId: ctx.token.userId,
        userName: ctx.token.userName,
        skipBackup: Boolean(skip_backup),
        allowMissing: false,
        allowDirectory: false,
      });
      const editRes = await executor.editFile(resolvedPath, {
        oldText: old_text,
        newText: new_text,
        replaceAll: replace_all,
      });
      return { ...editRes, revisionId };
    },
  }),

  defineTool({
    name: "write_file",
    title: "Write File",
    description:
      "Write or overwrite a UTF-8 text file on an authorized server (requires mcp:write).",
    requiredScope: McpScope.WRITE,
    readonlyAvailable: false,
    risk: "medium",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().describe("Absolute file path to write"),
      content: z.string().describe("File contents"),
      skip_backup: z
        .boolean()
        .optional()
        .describe(
          "Explicitly allow overwriting an existing file without a backup snapshot if it exceeds 512 KiB or cannot be snapshotted (default false)",
        ),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/tmp/example.txt",
      content: "Hello from PrivateMCP\n",
    },
    auditMeta: ({ server_id, path, content, skip_backup }) => ({
      serverId: server_id,
      args: {
        server_id,
        path,
        contentLength: content.length,
        skip_backup: Boolean(skip_backup),
      },
    }),
    handler: async ({ server_id, path, content, skip_backup }, ctx) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
      );
      const revisionId = await capturePreMutationSnapshot({
        serverId: server_id,
        resolvedPath,
        executor,
        operation: "write_file",
        userId: ctx.token.userId,
        userName: ctx.token.userName,
        skipBackup: Boolean(skip_backup),
        allowMissing: true,
        allowDirectory: false,
      });
      await executor.writeFile(resolvedPath, content);
      return {
        ok: true,
        path,
        bytesWritten: Buffer.byteLength(content, "utf8"),
        revisionId,
      };
    },
  }),

  defineTool({
    name: "rollback_file",
    title: "Rollback File / List Revisions",
    description:
      "List automatic pre-edit file backups or restore a file to a previous revision_id (requires mcp:write).",
    requiredScope: McpScope.WRITE,
    readonlyAvailable: false,
    risk: "medium",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      revision_id: z
        .string()
        .optional()
        .describe("Revision ID to restore; omit to list recent revisions"),
      path: z
        .string()
        .optional()
        .describe("Optional file path filter when listing revisions"),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/etc/nginx/nginx.conf",
    },
    handler: async ({ server_id, revision_id, path }) => {
      if (!revision_id) {
        return {
          revisions: RevisionsService.list(server_id, path),
        };
      }
      const { record: rev, previousBuffer } =
        RevisionsService.getById(revision_id);
      if (rev.serverId !== server_id) {
        throw new Error(
          `Access denied: revision '${revision_id}' belongs to a different server`,
        );
      }
      const { record: srv, executor } = ServersService.getExecutor(server_id);
      const resolvedPath = await PolicyService.assertRealPathAllowed(
        srv,
        executor,
        rev.path,
      );
      await executor.writeFileBuffer(resolvedPath, previousBuffer);
      return {
        ok: true,
        restoredRevisionId: rev.id,
        path: rev.path,
        bytesRestored: previousBuffer.length,
      };
    },
  }),

  defineTool({
    name: "transfer_file",
    title: "Transfer File Between Servers",
    description:
      "Stream a binary-safe file directly between two authorized servers (up to 25 MB, requires mcp:read + mcp:write).",
    requiredScope: McpScope.WRITE,
    readonlyAvailable: false,
    risk: "medium",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      source_server_id: z.string().describe("Source server ID"),
      source_path: z.string().describe("Absolute path on source server"),
      target_server_id: z.string().describe("Destination server ID"),
      target_path: z.string().describe("Absolute path on destination server"),
    },
    exampleArgs: {
      source_server_id: "srv_local",
      source_path: "/tmp/release.tar.gz",
      target_server_id: "srv_remote",
      target_path: "/opt/releases/release.tar.gz",
    },
    auditMeta: ({
      source_server_id,
      source_path,
      target_server_id,
      target_path,
    }) => ({
      serverId: target_server_id,
      args: { source_server_id, source_path, target_server_id, target_path },
    }),
    handler: async (
      { source_server_id, source_path, target_server_id, target_path },
      ctx,
    ) => {
      if (!ctx.hasScope(McpScope.READ)) {
        throw new Error(
          "Insufficient scope: 'mcp:read' is also required for transfer_file",
        );
      }
      assertServerAllowed(ctx.token, source_server_id);
      assertServerAllowed(ctx.token, target_server_id);

      const src = ServersService.getExecutor(source_server_id);
      const dst = ServersService.getExecutor(target_server_id);
      const resolvedSource = await PolicyService.assertRealPathAllowed(
        src.record,
        src.executor,
        source_path,
      );
      const resolvedTarget = await PolicyService.assertRealPathAllowed(
        dst.record,
        dst.executor,
        target_path,
      );

      const data = await src.executor.readFileBuffer(resolvedSource);
      await dst.executor.writeFileBuffer(resolvedTarget, data);
      return {
        ok: true,
        sourceServerId: source_server_id,
        sourcePath: source_path,
        targetServerId: target_server_id,
        targetPath: target_path,
        bytesTransferred: data.length,
      };
    },
  }),

  defineTool({
    name: "delete_file",
    title: "Delete File / Directory (with Auto-Backup)",
    description:
      "Delete a file (with automatic backup snapshot for rollback_file) or directory when recursive: true (requires mcp:write).",
    requiredScope: McpScope.WRITE,
    readonlyAvailable: false,
    risk: "high",
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      path: z.string().describe("Absolute path to delete"),
      recursive: z
        .boolean()
        .optional()
        .describe("Allow deleting directories recursively (default false)"),
      skip_backup: z
        .boolean()
        .optional()
        .describe(
          "Explicitly allow deleting an existing file without a backup snapshot if it exceeds 512 KiB or cannot be snapshotted (default false)",
        ),
    },
    exampleArgs: {
      server_id: "srv_local",
      path: "/tmp/old-cache.log",
      recursive: false,
    },
    auditMeta: ({ server_id, path, recursive, skip_backup }) => ({
      serverId: server_id,
      args: {
        server_id,
        path,
        recursive: Boolean(recursive),
        skip_backup: Boolean(skip_backup),
      },
    }),
    handler: async ({ server_id, path, recursive, skip_backup }, ctx) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedDeletePath = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        path,
        { followFinalSymlink: false },
      );

      let revisionId: string | null = null;
      let isSymlink = false;
      try {
        const targetPath = await executor.resolveRealPath(path, {
          followFinalSymlink: true,
        });
        isSymlink = targetPath !== resolvedDeletePath;
      } catch {
        // Treat unresolvable symlink loops as symlinks so delete can unlink safely
        isSymlink = true;
      }

      if (!isSymlink) {
        revisionId = await capturePreMutationSnapshot({
          serverId: server_id,
          resolvedPath: resolvedDeletePath,
          executor,
          operation: "delete_file",
          userId: ctx.token.userId,
          userName: ctx.token.userName,
          skipBackup: Boolean(skip_backup),
          allowMissing: false,
          allowDirectory: true,
        });
      }

      await executor.deleteFile(resolvedDeletePath, { recursive });
      return {
        ok: true,
        path,
        recursive: Boolean(recursive),
        revisionId,
      };
    },
  }),

  defineTool({
    name: "move_file",
    title: "Move / Rename File or Directory",
    description:
      "Atomically move or rename a file or directory on the same server (requires mcp:write).",
    requiredScope: McpScope.WRITE,
    readonlyAvailable: false,
    risk: "medium",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      source_path: z.string().describe("Current absolute path"),
      target_path: z.string().describe("New absolute destination path"),
    },
    exampleArgs: {
      server_id: "srv_local",
      source_path: "/etc/nginx/sites-available/app.conf",
      target_path: "/etc/nginx/sites-available/app.conf.bak",
    },
    handler: async ({ server_id, source_path, target_path }) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedSource = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        source_path,
        { followFinalSymlink: false },
      );
      await PolicyService.assertRealPathAllowed(record, executor, source_path, {
        followFinalSymlink: true,
      });
      const resolvedTarget = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        target_path,
        { followFinalSymlink: false },
      );
      await PolicyService.assertRealPathAllowed(record, executor, target_path, {
        followFinalSymlink: true,
      });
      await executor.moveFile(resolvedSource, resolvedTarget);
      return {
        ok: true,
        sourcePath: source_path,
        targetPath: target_path,
      };
    },
  }),
];
