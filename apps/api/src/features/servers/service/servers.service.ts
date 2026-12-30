import fs from "node:fs";
import os from "node:os";
import { count, eq, inArray } from "drizzle-orm";
import {
  ServerAuthType,
  ServerDriver,
  ServerRecord,
  ServerStatus,
  ServerTestResult,
  SseEventType,
} from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import {
  DEFAULT_BLOCKED_PATHS,
  fileRevisions,
  servers,
} from "../schema/servers.schema.js";
import { CONFIG } from "../../../common/config/index.js";
import { decryptSecret, encryptSecret, randomId } from "../../../common/crypto/index.js";
import { AppError, ForbiddenError, NotFoundError } from "../../../common/errors/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import { LocalServerDriver } from "../drivers/local.driver.js";
import { SshServerDriver } from "../drivers/ssh.driver.js";
import type { ServerExecutor } from "../drivers/server-driver.interface.js";
import type { CreateServerDto, UpdateServerDto } from "../dto/servers.dto.js";

function parseTags(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

function toServerRecord(row: typeof servers.$inferSelect): ServerRecord {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    driver: row.driver,
    host: row.host,
    port: row.port,
    username: row.username,
    authType: row.authType,
    hasCredential: Boolean(row.encryptedCredential),
    hostKeyFingerprint: row.hostKeyFingerprint,
    guardrailsEnabled: row.guardrailsEnabled,
    allowedPaths: parseTags(row.allowedPathsJson),
    blockedPaths: parseTags(row.blockedPathsJson),
    blockedCommands: parseTags(row.blockedCommandsJson),
    tags: parseTags(row.tagsJson),
    status: row.status,
    lastCheckedAt: row.lastCheckedAt,
    lastError: row.lastError,
    osInfo: row.osInfo,
    enabled: row.enabled,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export class ServersService {
  static ensureDefaultLocalServer(): void {
    if (!CONFIG.ENABLE_LOCAL_SERVER) return;

    const total = db.select({ c: count() }).from(servers).get()?.c ?? 0;
    if (total > 0) return;

    let localOsInfo = `${os.platform()} ${os.arch()} ${os.release()}`;
    try {
      const osRelease = fs.readFileSync("/etc/os-release", "utf8");
      const match =
        osRelease.match(/^PRETTY_NAME=(?:"([^"]+)"|'([^']+)'|(.+))$/m) ??
        osRelease.match(/^NAME=(?:"([^"]+)"|'([^']+)'|(.+))$/m);
      const distro = (match?.[1] || match?.[2] || match?.[3] || "").trim();
      if (distro) {
        localOsInfo = `${distro} — ${os.type()} ${os.release()} ${os.arch()}`;
      }
    } catch {
      // fallback to os.platform()
    }

    const now = Date.now();
    db.insert(servers)
      .values({
        id: "srv_local",
        name: `local (${os.hostname()})`,
        description: "Local host machine (local driver)",
        driver: ServerDriver.LOCAL,
        host: "127.0.0.1",
        port: null,
        username: os.userInfo().username,
        authType: ServerAuthType.NONE,
        encryptedCredential: null,
        encryptedPassphrase: null,
        hostKeyFingerprint: null,
        tagsJson: JSON.stringify(["local"]),
        status: ServerStatus.ONLINE,
        lastCheckedAt: now,
        lastError: null,
        osInfo: localOsInfo,
        enabled: true,
        createdAt: now,
        updatedAt: now,
      })
      .run();
  }

  static list(): ServerRecord[] {
    return db
      .select()
      .from(servers)
      .orderBy(servers.name)
      .all()
      .map(toServerRecord);
  }

  static listByIds(ids: string[]): ServerRecord[] {
    if (ids.length === 0) return [];
    return db
      .select()
      .from(servers)
      .where(inArray(servers.id, ids))
      .orderBy(servers.name)
      .all()
      .filter((s) => s.enabled)
      .map(toServerRecord);
  }

  static getById(id: string): ServerRecord {
    const row = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!row) throw new NotFoundError(`Server '${id}' not found`);
    return toServerRecord(row);
  }

  static create(input: CreateServerDto): ServerRecord {
    if (input.driver === ServerDriver.LOCAL && !CONFIG.ENABLE_LOCAL_SERVER) {
      throw new ForbiddenError(
        "Local server driver is disabled (ENABLE_LOCAL_SERVER=false). Set ENABLE_LOCAL_SERVER=true to opt in, or register an SSH server with a dedicated OS user.",
      );
    }

    if (input.driver === ServerDriver.SSH && (!input.host || !input.username)) {
      throw new AppError(
        "SSH servers require host and username",
        400,
        "INVALID_SERVER_CONFIG",
      );
    }

    const now = Date.now();
    const id = randomId("srv");

    db.insert(servers)
      .values({
        id,
        name: input.name.trim(),
        description: input.description?.trim() || null,
        driver: input.driver,
        host:
          input.host?.trim() ||
          (input.driver === ServerDriver.LOCAL ? "127.0.0.1" : null),
        port: input.driver === ServerDriver.SSH ? (input.port ?? 22) : null,
        username: input.username?.trim() || null,
        authType: input.authType,
        encryptedCredential: input.credential ? encryptSecret(input.credential) : null,
        encryptedPassphrase: input.passphrase ? encryptSecret(input.passphrase) : null,
        hostKeyFingerprint: input.hostKeyFingerprint?.trim() || null,
        guardrailsEnabled: input.guardrailsEnabled ?? true,
        allowedPathsJson: JSON.stringify(input.allowedPaths ?? []),
        blockedPathsJson: JSON.stringify(
          input.blockedPaths ?? [...DEFAULT_BLOCKED_PATHS],
        ),
        blockedCommandsJson: JSON.stringify(input.blockedCommands ?? []),
        tagsJson: JSON.stringify(input.tags ?? []),
        status: ServerStatus.UNKNOWN,
        lastCheckedAt: null,
        lastError: null,
        osInfo: null,
        enabled: input.enabled ?? true,
        createdAt: now,
        updatedAt: now,
      })
      .run();

    const created = ServersService.getById(id);
    sseManager.broadcast(SseEventType.SERVER_STATUS_UPDATED, created);
    return created;
  }

  static update(id: string, input: UpdateServerDto): ServerRecord {
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) throw new NotFoundError(`Server '${id}' not found`);

    const now = Date.now();
    db.update(servers)
      .set({
        name: input.name !== undefined ? input.name.trim() : existing.name,
        description:
          input.description !== undefined
            ? input.description.trim() || null
            : existing.description,
        host: input.host !== undefined ? input.host.trim() : existing.host,
        port: input.port !== undefined ? input.port : existing.port,
        username:
          input.username !== undefined ? input.username.trim() : existing.username,
        authType: input.authType !== undefined ? input.authType : existing.authType,
        encryptedCredential:
          input.credential !== undefined && input.credential !== ""
            ? encryptSecret(input.credential)
            : existing.encryptedCredential,
        encryptedPassphrase:
          input.passphrase !== undefined && input.passphrase !== ""
            ? encryptSecret(input.passphrase)
            : existing.encryptedPassphrase,
        hostKeyFingerprint:
          input.hostKeyFingerprint !== undefined
            ? input.hostKeyFingerprint?.trim() || null
            : existing.hostKeyFingerprint,
        guardrailsEnabled:
          input.guardrailsEnabled !== undefined
            ? input.guardrailsEnabled
            : existing.guardrailsEnabled,
        allowedPathsJson:
          input.allowedPaths !== undefined
            ? JSON.stringify(input.allowedPaths)
            : existing.allowedPathsJson,
        blockedPathsJson:
          input.blockedPaths !== undefined
            ? JSON.stringify(input.blockedPaths)
            : existing.blockedPathsJson,
        blockedCommandsJson:
          input.blockedCommands !== undefined
            ? JSON.stringify(input.blockedCommands)
            : existing.blockedCommandsJson,
        tagsJson:
          input.tags !== undefined
            ? JSON.stringify(input.tags)
            : existing.tagsJson,
        enabled: input.enabled !== undefined ? input.enabled : existing.enabled,
        updatedAt: now,
      })
      .where(eq(servers.id, id))
      .run();

    const updated = ServersService.getById(id);
    sseManager.broadcast(SseEventType.SERVER_STATUS_UPDATED, updated);
    return updated;
  }

  static remove(id: string): void {
    db.transaction((tx) => {
      const res = tx.delete(servers).where(eq(servers.id, id)).run();
      if (res.changes === 0) {
        throw new NotFoundError(`Server '${id}' not found`);
      }
      tx.delete(fileRevisions).where(eq(fileRevisions.serverId, id)).run();
    });
    sseManager.broadcast(SseEventType.SERVER_STATUS_UPDATED, {
      id,
      action: "deleted",
    });
  }

  static getExecutor(serverId: string): {
    record: ServerRecord;
    executor: ServerExecutor;
  } {
    const row = db.select().from(servers).where(eq(servers.id, serverId)).get();
    if (!row) throw new NotFoundError(`Server '${serverId}' not found`);
    if (!row.enabled) {
      throw new AppError(
        `Server '${row.name}' is currently disabled`,
        403,
        "SERVER_DISABLED",
      );
    }

    const record = toServerRecord(row);
    if (row.driver === ServerDriver.LOCAL) {
      if (!CONFIG.ENABLE_LOCAL_SERVER) {
        throw new ForbiddenError(
          "Local server driver is disabled (ENABLE_LOCAL_SERVER=false). Set ENABLE_LOCAL_SERVER=true to opt in, or migrate this host to SSH.",
        );
      }
      return { record, executor: new LocalServerDriver() };
    }

    return {
      record,
      executor: new SshServerDriver({
        host: row.host || "127.0.0.1",
        port: row.port ?? 22,
        username: row.username || "root",
        authType: row.authType,
        credential: row.encryptedCredential
          ? decryptSecret(row.encryptedCredential)
          : undefined,
        passphrase: row.encryptedPassphrase
          ? decryptSecret(row.encryptedPassphrase)
          : undefined,
        hostKeyFingerprint: row.hostKeyFingerprint,
        onHostKeyLearned: (fingerprint) => {
          db.update(servers)
            .set({ hostKeyFingerprint: fingerprint, updatedAt: Date.now() })
            .where(eq(servers.id, row.id))
            .run();
        },
      }),
    };
  }

  static async testConnection(serverId: string): Promise<ServerTestResult> {
    const started = Date.now();
    try {
      const { executor } = ServersService.getExecutor(serverId);
      const info = await executor.getSystemInfo();
      const latencyMs = Date.now() - started;
      const now = Date.now();

      db.update(servers)
        .set({
          status: ServerStatus.ONLINE,
          lastCheckedAt: now,
          lastError: null,
          osInfo: `${info.platform} — ${info.kernel}`,
          updatedAt: now,
        })
        .where(eq(servers.id, serverId))
        .run();

      const updated = ServersService.getById(serverId);
      sseManager.broadcast(SseEventType.SERVER_STATUS_UPDATED, updated);

      return {
        serverId,
        ok: true,
        latencyMs,
        hostname: info.hostname,
        osInfo: `${info.platform} — ${info.kernel}`,
        uptime: info.uptime,
      };
    } catch (err: unknown) {
      const latencyMs = Date.now() - started;
      const errorMsg = err instanceof Error ? err.message : String(err);
      const now = Date.now();

      db.update(servers)
        .set({
          status: ServerStatus.ERROR,
          lastCheckedAt: now,
          lastError: errorMsg,
          updatedAt: now,
        })
        .where(eq(servers.id, serverId))
        .run();

      const updated = ServersService.getById(serverId);
      sseManager.broadcast(SseEventType.SERVER_STATUS_UPDATED, updated);

      return { serverId, ok: false, latencyMs, error: errorMsg };
    }
  }
}
