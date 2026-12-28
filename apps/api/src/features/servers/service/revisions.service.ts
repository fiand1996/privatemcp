import { and, desc, eq, lt } from "drizzle-orm";
import type { FileRevisionRecord } from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { db } from "../../../common/db/index.js";
import { fileRevisions } from "../schema/servers.schema.js";
import {
  decryptSecret,
  encryptSecret,
  randomId,
} from "../../../common/crypto/index.js";
import { NotFoundError } from "../../../common/errors/index.js";

const MAX_SNAPSHOT_BYTES = 512 * 1024;
const MAX_STORED_REVISIONS = 500;
export const ENCRYPTED_REVISION_PREFIX = "pmcp:enc:v1:";

function encryptRevisionContent(plaintext: string): string {
  return `${ENCRYPTED_REVISION_PREFIX}${encryptSecret(plaintext)}`;
}

function decryptRevisionContent(stored: string): string {
  if (stored.startsWith(ENCRYPTED_REVISION_PREFIX)) {
    return decryptSecret(stored.slice(ENCRYPTED_REVISION_PREFIX.length));
  }
  // Backward-compatible fallback for legacy plaintext rows
  return stored;
}

function toRecord(row: typeof fileRevisions.$inferSelect): FileRevisionRecord {
  return {
    id: row.id,
    serverId: row.serverId,
    path: row.path,
    operation: row.operation,
    bytesBefore: row.bytesBefore,
    userId: row.userId,
    userName: row.userName,
    createdAt: row.createdAt,
  };
}

export class RevisionsService {
  static pruneExpired(ttlDays = CONFIG.MCP.FILE_REVISIONS_TTL_DAYS): number {
    const cutoff = Date.now() - Math.max(1, ttlDays) * 24 * 60 * 60 * 1000;
    const res = db
      .delete(fileRevisions)
      .where(lt(fileRevisions.createdAt, cutoff))
      .run();
    return res.changes;
  }

  static createSnapshot(params: {
    serverId: string;
    path: string;
    previousContent: string;
    operation: string;
    userId?: string | null;
    userName?: string | null;
  }): string | null {
    const bytes = Buffer.byteLength(params.previousContent, "utf8");
    if (bytes > MAX_SNAPSHOT_BYTES) {
      return null;
    }

    const id = randomId("rev");
    const encryptedContent = encryptRevisionContent(params.previousContent);

    db.transaction((tx) => {
      tx.insert(fileRevisions)
        .values({
          id,
          serverId: params.serverId,
          path: params.path,
          previousContent: encryptedContent,
          bytesBefore: bytes,
          operation: params.operation,
          userId: params.userId ?? null,
          userName: params.userName ?? null,
          createdAt: Date.now(),
        })
        .run();

      // 1. Enforce per-file revision retention (default max 20 per file)
      const perFileIds = tx
        .select({ id: fileRevisions.id })
        .from(fileRevisions)
        .where(
          and(
            eq(fileRevisions.serverId, params.serverId),
            eq(fileRevisions.path, params.path),
          ),
        )
        .orderBy(desc(fileRevisions.createdAt))
        .all();

      const maxPerFile = Math.max(1, CONFIG.MCP.MAX_REVISIONS_PER_FILE);
      if (perFileIds.length > maxPerFile) {
        for (const stale of perFileIds.slice(maxPerFile)) {
          tx.delete(fileRevisions).where(eq(fileRevisions.id, stale.id)).run();
        }
      }

      // 2. Enforce global cap
      const allIds = tx
        .select({ id: fileRevisions.id })
        .from(fileRevisions)
        .orderBy(desc(fileRevisions.createdAt))
        .all();

      if (allIds.length > MAX_STORED_REVISIONS) {
        for (const stale of allIds.slice(MAX_STORED_REVISIONS)) {
          tx.delete(fileRevisions).where(eq(fileRevisions.id, stale.id)).run();
        }
      }
    });

    return id;
  }

  static list(
    serverId: string,
    filePath?: string,
    limit = 20,
  ): FileRevisionRecord[] {
    const conditions = [eq(fileRevisions.serverId, serverId)];
    if (filePath) {
      conditions.push(eq(fileRevisions.path, filePath));
    }
    const rows = db
      .select()
      .from(fileRevisions)
      .where(and(...conditions))
      .orderBy(desc(fileRevisions.createdAt))
      .limit(Math.max(1, Math.min(limit, 100)))
      .all();

    return rows.map(toRecord);
  }

  static getById(revisionId: string): {
    record: FileRevisionRecord;
    previousContent: string;
  } {
    const row = db
      .select()
      .from(fileRevisions)
      .where(eq(fileRevisions.id, revisionId))
      .get();

    if (!row) {
      throw new NotFoundError(`File revision '${revisionId}' not found`);
    }

    return {
      record: toRecord(row),
      previousContent: decryptRevisionContent(row.previousContent),
    };
  }
}
