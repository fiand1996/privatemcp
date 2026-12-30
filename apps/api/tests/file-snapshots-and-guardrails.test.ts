import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { eq } from "drizzle-orm";
import { McpScope, ServerDriver, UserRole } from "@repo/contracts";
import type { SFTPWrapper, Stats } from "ssh2";

process.env.DATABASE_URL = ":memory:";
process.env.ENABLE_LOCAL_SERVER = "true";
process.env.JWT_SECRET = "test-snapshots-guardrails-jwt-secret-1234567890";
process.env.ENCRYPTION_KEY = "test-snapshots-guardrails-enc-key-1234567890";
process.env.PUBLIC_URL = "http://127.0.0.1:0";

const { db, runMigrations } = await import("../src/common/db/index.js");
const { AuthService } = await import(
  "../src/features/auth/service/auth.service.js"
);
const { ApiKeysService } = await import(
  "../src/features/api-keys/service/api-keys.service.js"
);
const { ServersService } = await import(
  "../src/features/servers/service/servers.service.js"
);
const { PolicyService } = await import(
  "../src/features/servers/service/policy.service.js"
);
const {
  ENCRYPTED_BINARY_REVISION_PREFIX,
  ENCRYPTED_REVISION_PREFIX,
  MAX_SNAPSHOT_BYTES,
  RevisionsService,
} = await import("../src/features/servers/service/revisions.service.js");
const { fileRevisions } = await import(
  "../src/features/servers/schema/servers.schema.js"
);
const { readSftpFileBuffer } = await import(
  "../src/features/servers/drivers/ssh.driver.js"
);
const { default: app } = await import("../src/app.js");

let server: http.Server;
let baseUrl: string;
let apiKeySecret: string;
let tempDir: string;

async function callMcpTool(
  name: string,
  args: Record<string, unknown>,
): Promise<{ isError: boolean; text: string; json: Record<string, unknown> | null }> {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${apiKeySecret}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    }),
  });
  assert.equal(res.status, 200);
  const body = await res.text();
  const dataLine = body.split("\n").find((l) => l.startsWith("data: "));
  const payload = dataLine ? JSON.parse(dataLine.slice(6)) : JSON.parse(body);
  const text: string = payload?.result?.content?.[0]?.text ?? "";
  let json: Record<string, unknown> | null = null;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = null;
  }
  return {
    isError: Boolean(payload?.result?.isError),
    text,
    json,
  };
}

function makeMockSftp(opts: {
  statErr?: Error & { code?: number | string };
  size?: number;
  isDir?: boolean;
  chunks?: Buffer[];
  streamErr?: Error;
  onCreateReadStream?: () => void;
}): Pick<SFTPWrapper, "stat" | "createReadStream"> {
  return {
    stat(_filePath, cb) {
      if (opts.statErr) {
        cb(opts.statErr, undefined as unknown as Stats);
        return;
      }
      const fakeStats = {
        size: opts.size ?? 0,
        isDirectory: () => Boolean(opts.isDir),
      } as unknown as Stats;
      cb(null, fakeStats);
    },
    createReadStream() {
      opts.onCreateReadStream?.();
      const ee = new EventEmitter() as ReturnType<SFTPWrapper["createReadStream"]> & {
        destroy: () => void;
      };
      let destroyed = false;
      ee.destroy = () => {
        destroyed = true;
      };
      queueMicrotask(() => {
        if (opts.streamErr) {
          ee.emit("error", opts.streamErr);
          ee.emit("close");
          return;
        }
        for (const chunk of opts.chunks ?? []) {
          if (destroyed) break;
          ee.emit("data", chunk);
        }
        if (!destroyed) {
          ee.emit("close");
        }
      });
      return ee;
    },
  };
}

describe("File revision snapshots (raw bytes & fail-closed) and command guardrails", () => {
  before(async () => {
    runMigrations();
    ServersService.ensureDefaultLocalServer();
    tempDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "pmcp-snapshots-")),
    );

    const admin = AuthService.setupInitialAdmin({
      username: "admin",
      email: "admin@example.local",
      password: "AdminPassword123!",
      name: "Admin",
    });
    assert.equal(admin.role, UserRole.ADMIN);

    const createdKey = ApiKeysService.create(admin, {
      name: "Snapshot Test Key",
      scopes: [McpScope.READ, McpScope.WRITE, McpScope.EXEC],
      allowedModules: [],
      allowedServerIds: ["srv_local"],
      readonlyOnly: false,
      endpointSlug: null,
      expiresAt: null,
    });
    apiKeySecret = createdKey.secret;

    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it("snapshots and rolls back a 300 KiB text file without 256 KiB truncation across edit, write, and delete", async () => {
    const filePath = path.join(tempDir, "large-300k.txt");
    const middlePad = "A".repeat(300 * 1024);
    const original = `START_SENTINEL_300K\n${middlePad}\nEND_SENTINEL_300K\n`;
    const originalBuf = Buffer.from(original, "utf8");
    assert.ok(originalBuf.length > 256 * 1024);
    assert.ok(originalBuf.length <= MAX_SNAPSHOT_BYTES);
    await fs.writeFile(filePath, originalBuf);

    // 1. edit_file -> full snapshot (no truncation) -> rollback_file restores exact bytes
    const editRes = await callMcpTool("edit_file", {
      server_id: "srv_local",
      path: filePath,
      old_text: "END_SENTINEL_300K",
      new_text: "END_SENTINEL_MODIFIED",
    });
    assert.equal(editRes.isError, false, editRes.text);
    const editRevId = editRes.json?.revisionId as string;
    assert.ok(editRevId);

    const storedEditRev = RevisionsService.getById(editRevId);
    assert.equal(storedEditRev.record.bytesBefore, originalBuf.length);
    assert.equal(storedEditRev.previousContent.includes("[file truncated]"), false);
    assert.equal(Buffer.compare(storedEditRev.previousBuffer, originalBuf), 0);

    const rbEdit = await callMcpTool("rollback_file", {
      server_id: "srv_local",
      revision_id: editRevId,
    });
    assert.equal(rbEdit.isError, false, rbEdit.text);
    const afterEditRollback = await fs.readFile(filePath);
    assert.equal(Buffer.compare(afterEditRollback, originalBuf), 0);

    // 2. write_file -> full snapshot -> rollback_file restores exact bytes
    const writeRes = await callMcpTool("write_file", {
      server_id: "srv_local",
      path: filePath,
      content: "tiny overwrite\n",
    });
    assert.equal(writeRes.isError, false, writeRes.text);
    const writeRevId = writeRes.json?.revisionId as string;
    assert.ok(writeRevId);

    const rbWrite = await callMcpTool("rollback_file", {
      server_id: "srv_local",
      revision_id: writeRevId,
    });
    assert.equal(rbWrite.isError, false, rbWrite.text);
    assert.equal(Buffer.compare(await fs.readFile(filePath), originalBuf), 0);

    // 3. delete_file -> full snapshot -> rollback_file restores exact bytes
    const delRes = await callMcpTool("delete_file", {
      server_id: "srv_local",
      path: filePath,
    });
    assert.equal(delRes.isError, false, delRes.text);
    const delRevId = delRes.json?.revisionId as string;
    assert.ok(delRevId);

    const rbDel = await callMcpTool("rollback_file", {
      server_id: "srv_local",
      revision_id: delRevId,
    });
    assert.equal(rbDel.isError, false, rbDel.text);
    assert.equal(Buffer.compare(await fs.readFile(filePath), originalBuf), 0);
  });

  it("aborts edit_file, write_file, and delete_file on files exceeding 512 KiB unless skip_backup: true", async () => {
    const filePath = path.join(tempDir, "oversized-560k.txt");
    const original = `HEAD\n${"B".repeat(560 * 1024)}\nTAIL_TOKEN\n`;
    const originalBuf = Buffer.from(original, "utf8");
    assert.ok(originalBuf.length > MAX_SNAPSHOT_BYTES);
    await fs.writeFile(filePath, originalBuf);

    // edit_file fails closed and preserves file
    const editBlocked = await callMcpTool("edit_file", {
      server_id: "srv_local",
      path: filePath,
      old_text: "TAIL_TOKEN",
      new_text: "CHANGED",
    });
    assert.equal(editBlocked.isError, true);
    assert.match(editBlocked.text, /skip_backup: true/);
    assert.equal(Buffer.compare(await fs.readFile(filePath), originalBuf), 0);

    // write_file fails closed and preserves file
    const writeBlocked = await callMcpTool("write_file", {
      server_id: "srv_local",
      path: filePath,
      content: "should not overwrite",
    });
    assert.equal(writeBlocked.isError, true);
    assert.match(writeBlocked.text, /skip_backup: true/);
    assert.equal(Buffer.compare(await fs.readFile(filePath), originalBuf), 0);

    // delete_file fails closed and preserves file
    const delBlocked = await callMcpTool("delete_file", {
      server_id: "srv_local",
      path: filePath,
    });
    assert.equal(delBlocked.isError, true);
    assert.match(delBlocked.text, /skip_backup: true/);
    assert.equal(Buffer.compare(await fs.readFile(filePath), originalBuf), 0);

    // Explicit opt-out with skip_backup: true succeeds with revisionId: null
    const editAllowed = await callMcpTool("edit_file", {
      server_id: "srv_local",
      path: filePath,
      old_text: "TAIL_TOKEN",
      new_text: "TAIL_UPDATED",
      skip_backup: true,
    });
    assert.equal(editAllowed.isError, false, editAllowed.text);
    assert.equal(editAllowed.json?.revisionId, null);
    assert.match(await fs.readFile(filePath, "utf8"), /TAIL_UPDATED/);

    const writeAllowed = await callMcpTool("write_file", {
      server_id: "srv_local",
      path: filePath,
      content: `NEW_OVERWRITE\n${"C".repeat(560 * 1024)}\n`,
      skip_backup: true,
    });
    assert.equal(writeAllowed.isError, false, writeAllowed.text);
    assert.equal(writeAllowed.json?.revisionId, null);

    const delAllowed = await callMcpTool("delete_file", {
      server_id: "srv_local",
      path: filePath,
      skip_backup: true,
    });
    assert.equal(delAllowed.isError, false, delAllowed.text);
    assert.equal(delAllowed.json?.revisionId, null);
    await assert.rejects(() => fs.stat(filePath), { code: "ENOENT" });
  });

  it("allows write_file on brand-new paths without skip_backup and aborts on unreadable existing files unless skip_backup: true", async () => {
    const newFile = path.join(tempDir, "nested-new", "fresh.txt");
    const createRes = await callMcpTool("write_file", {
      server_id: "srv_local",
      path: newFile,
      content: "brand new content\n",
    });
    assert.equal(createRes.isError, false, createRes.text);
    assert.equal(createRes.json?.revisionId, null);
    assert.equal(await fs.readFile(newFile, "utf8"), "brand new content\n");

    if (typeof process.getuid === "function" && process.getuid() !== 0) {
      const unreadable = path.join(tempDir, "unreadable.dat");
      await fs.writeFile(unreadable, "secret-data", "utf8");
      await fs.chmod(unreadable, 0o000);

      try {
        const delBlocked = await callMcpTool("delete_file", {
          server_id: "srv_local",
          path: unreadable,
        });
        assert.equal(delBlocked.isError, true);
        assert.match(delBlocked.text, /Backup snapshot failed/);
        assert.ok(await fs.stat(unreadable));

        const delAllowed = await callMcpTool("delete_file", {
          server_id: "srv_local",
          path: unreadable,
          skip_backup: true,
        });
        assert.equal(delAllowed.isError, false, delAllowed.text);
        await assert.rejects(() => fs.stat(unreadable), { code: "ENOENT" });
      } finally {
        await fs.chmod(unreadable, 0o600).catch(() => {});
      }
    }
  });

  it("preserves arbitrary binary bytes losslessly across write_file, delete_file, and rollback_file", async () => {
    const binPath = path.join(tempDir, "sample.bin");
    const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const allBytes = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    const invalidUtf8 = Buffer.from([0xff, 0xfe, 0x80, 0x81, 0x00, 0xc0, 0xaf]);
    // Build ~300 KiB binary payload (> 256 KiB output limit, <= 512 KiB snapshot limit)
    const chunks: Buffer[] = [pngSig, invalidUtf8];
    for (let i = 0; i < 1200; i += 1) {
      chunks.push(allBytes);
    }
    const originalBin = Buffer.concat(chunks);
    assert.ok(originalBin.length > 256 * 1024);
    assert.ok(originalBin.length <= MAX_SNAPSHOT_BYTES);
    await fs.writeFile(binPath, originalBin);

    // Overwrite binary file -> verify encrypted base64 revision format -> rollback exact bytes
    const overwriteRes = await callMcpTool("write_file", {
      server_id: "srv_local",
      path: binPath,
      content: "corrupted text overwrite",
    });
    assert.equal(overwriteRes.isError, false, overwriteRes.text);
    const revId = overwriteRes.json?.revisionId as string;
    assert.ok(revId);

    const rawRow = db
      .select()
      .from(fileRevisions)
      .where(eq(fileRevisions.id, revId))
      .get();
    assert.ok(rawRow);
    assert.ok(rawRow.previousContent.startsWith(ENCRYPTED_REVISION_PREFIX));
    assert.ok(rawRow.previousContent.startsWith(ENCRYPTED_BINARY_REVISION_PREFIX));
    assert.equal(rawRow.bytesBefore, originalBin.length);

    const rbRes = await callMcpTool("rollback_file", {
      server_id: "srv_local",
      revision_id: revId,
    });
    assert.equal(rbRes.isError, false, rbRes.text);
    assert.equal(rbRes.json?.bytesRestored, originalBin.length);
    const restoredAfterWrite = await fs.readFile(binPath);
    assert.equal(Buffer.compare(restoredAfterWrite, originalBin), 0);

    // Delete binary file -> rollback exact bytes
    const delRes = await callMcpTool("delete_file", {
      server_id: "srv_local",
      path: binPath,
    });
    assert.equal(delRes.isError, false, delRes.text);
    const delRevId = delRes.json?.revisionId as string;
    assert.ok(delRevId);

    const rbDelRes = await callMcpTool("rollback_file", {
      server_id: "srv_local",
      revision_id: delRevId,
    });
    assert.equal(rbDelRes.isError, false, rbDelRes.text);
    const restoredAfterDelete = await fs.readFile(binPath);
    assert.equal(Buffer.compare(restoredAfterDelete, originalBin), 0);
  });

  it("readSftpFileBuffer preserves binary bytes and normalizes ENOENT, EISDIR, and FILE_TOO_LARGE", async () => {
    const part1 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe]);
    const part2 = Buffer.alloc(300 * 1024, 0xab);
    const expected = Buffer.concat([part1, part2]);

    const okSftp = makeMockSftp({
      size: expected.length,
      chunks: [part1, part2],
    });
    const readBuf = await readSftpFileBuffer(
      okSftp,
      "/remote/blob.bin",
      MAX_SNAPSHOT_BYTES,
    );
    assert.equal(Buffer.compare(readBuf, expected), 0);

    // SFTP status code 2 -> ENOENT
    const missingErr = Object.assign(new Error("No such file"), { code: 2 });
    await assert.rejects(
      () =>
        readSftpFileBuffer(
          makeMockSftp({ statErr: missingErr }),
          "/remote/missing.txt",
          MAX_SNAPSHOT_BYTES,
        ),
      (err: NodeJS.ErrnoException) => err.code === "ENOENT",
    );

    // Directory -> EISDIR without opening read stream
    let dirStreamOpened = false;
    await assert.rejects(
      () =>
        readSftpFileBuffer(
          makeMockSftp({
            isDir: true,
            size: 4096,
            onCreateReadStream: () => {
              dirStreamOpened = true;
            },
          }),
          "/remote/dir",
          MAX_SNAPSHOT_BYTES,
        ),
      (err: NodeJS.ErrnoException) => err.code === "EISDIR",
    );
    assert.equal(dirStreamOpened, false);

    // Stat size > maxBytes -> FILE_TOO_LARGE without opening stream
    let bigStreamOpened = false;
    await assert.rejects(
      () =>
        readSftpFileBuffer(
          makeMockSftp({
            size: MAX_SNAPSHOT_BYTES + 1,
            onCreateReadStream: () => {
              bigStreamOpened = true;
            },
          }),
          "/remote/huge.bin",
          MAX_SNAPSHOT_BYTES,
        ),
      (err: NodeJS.ErrnoException) => err.code === "FILE_TOO_LARGE",
    );
    assert.equal(bigStreamOpened, false);

    // Growing/lying stream exceeding maxBytes aborts mid-stream with FILE_TOO_LARGE
    await assert.rejects(
      () =>
        readSftpFileBuffer(
          makeMockSftp({
            size: 100,
            chunks: [Buffer.alloc(300 * 1024, 1), Buffer.alloc(300 * 1024, 2)],
          }),
          "/remote/growing.log",
          MAX_SNAPSHOT_BYTES,
        ),
      (err: NodeJS.ErrnoException) => err.code === "FILE_TOO_LARGE",
    );
  });

  it("blocks split, wrapped, and structured destructive commands while allowing safe scoped commands", () => {
    const guardedServer = ServersService.create({
      name: "Guardrail Policy Test Host",
      driver: ServerDriver.LOCAL,
      guardrailsEnabled: true,
      allowedPaths: [],
      blockedPaths: [],
      blockedCommands: [],
    });

    const blockedCommands = [
      "rm -r -f /",
      "rm -f -r /",
      "rm --recursive --force /",
      "rm -rf --no-preserve-root /",
      "rm -rf /*",
      "rm -R /etc/..",
      "rm -rf -- /",
      "rm -r /tmp/safe /",
      "sudo rm -r -f /",
      "sudo -u root env -i /bin/rm -r -f /",
      "echo ok && rm -r -f /",
      'bash -c "rm -r -f /"',
      "sudo sh -lc 'find / -delete'",
      "find / -delete",
      "find / -mindepth 1 -delete",
      "find / -type f -exec rm -rf {} +",
      "find / -execdir /bin/shred {} \\;",
      "wipefs -a /dev/sda",
      "blkdiscard /dev/nvme0n1",
      "sgdisk --zap-all /dev/sda",
      "shred -n 1 /dev/nvme0n1",
      "mkfs.ext4 /dev/sdb1",
      "dd if=/dev/zero of=/dev/mmcblk0 bs=1M",
      "cat /dev/zero > /dev/sda",
      "chmod -R 000 /",
      "chown --recursive nobody:nogroup /",
      ":(){ :|:& };:",
    ];

    for (const cmd of blockedCommands) {
      assert.throws(
        () => PolicyService.assertCommandAllowed(guardedServer, cmd),
        /Access denied by server guardrail/,
        `Expected command to be blocked: ${cmd}`,
      );
    }

    const allowedCommands = [
      "rm -rf /tmp/privatemcp-build",
      "rm -r -f /var/cache/app",
      "find /tmp/cache -delete",
      'find / -name "*.log" 2>/dev/null',
      "find /var/log -type f -exec rm -f {} +",
      "chmod -R 755 /opt/app",
      "chown -R www-data:www-data /var/www/html",
      'bash -c "echo hello world"',
      "shred -u /tmp/secret.tmp",
      "dd if=/dev/zero of=/tmp/test.img bs=1M count=1",
    ];

    for (const cmd of allowedCommands) {
      assert.doesNotThrow(
        () => PolicyService.assertCommandAllowed(guardedServer, cmd),
        `Expected command to be allowed: ${cmd}`,
      );
    }
  });
});
