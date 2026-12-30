import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import Database from "better-sqlite3";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { migrate } from "drizzle-orm/better-sqlite3/migrator";
import * as schema from "./schema.js";
import { CONFIG } from "../config/index.js";
import { createScopedLogger } from "../logger/index.js";

const log = createScopedLogger("Database");

const databasePath = CONFIG.DATABASE_URL;
const resolvedDatabasePath =
  databasePath === ":memory:" ? databasePath : resolve(databasePath);

if (resolvedDatabasePath !== ":memory:") {
  mkdirSync(dirname(resolvedDatabasePath), { recursive: true });
}

export const sqlite = new Database(resolvedDatabasePath, {
  timeout: 10000,
});
sqlite.pragma("journal_mode = WAL");
sqlite.pragma("synchronous = NORMAL");
sqlite.pragma("foreign_keys = ON");
sqlite.pragma("wal_autocheckpoint = 200");

function hardenDatabaseFilePermissions(): void {
  if (resolvedDatabasePath === ":memory:") return;
  for (const filePath of [
    resolvedDatabasePath,
    `${resolvedDatabasePath}-wal`,
    `${resolvedDatabasePath}-shm`,
  ]) {
    if (!existsSync(filePath)) continue;
    try {
      chmodSync(filePath, 0o600);
    } catch {
      // Best-effort on filesystems that support POSIX permissions
    }
  }
}

hardenDatabaseFilePermissions();

export const db = drizzle(sqlite, { schema });

export function getMigrationsFolder(): string {
  const candidates = [
    resolve(process.cwd(), "drizzle"),
    resolve(process.cwd(), "apps/api/drizzle"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return resolve(process.cwd(), "drizzle");
}

export function runMigrations(): void {
  const migrationsFolder = getMigrationsFolder();
  if (!existsSync(migrationsFolder)) {
    log.warn(
      { migrationsFolder },
      "Migrations folder not found, skipping auto-migration",
    );
    return;
  }

  try {
    log.info({ migrationsFolder }, "Auto-applying migrations...");
    migrate(db, { migrationsFolder });
    hardenDatabaseFilePermissions();
    log.info("Database migrations applied successfully");
  } catch (err: unknown) {
    log.error({ err }, "Database migration error");
    throw err;
  }
}

export function checkpointDatabase(mode: "PASSIVE" | "TRUNCATE" = "PASSIVE"): void {
  if (!sqlite.open || resolvedDatabasePath === ":memory:") return;
  try {
    sqlite.pragma(`wal_checkpoint(${mode})`);
  } catch (err: unknown) {
    log.warn({ err, mode }, "SQLite WAL checkpoint failed");
  }
}

export function checkpointAndCloseDatabase(): void {
  if (!sqlite.open) return;
  checkpointDatabase("TRUNCATE");
  try {
    sqlite.close();
    log.info("SQLite database checkpointed and closed cleanly");
  } catch (err: unknown) {
    log.warn({ err }, "Error closing SQLite database");
  }
}

export { schema };
