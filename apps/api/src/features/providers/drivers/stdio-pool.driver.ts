import crypto from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  UpstreamTransport,
  type DiscoveredUpstreamTool,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { ForbiddenError } from "../../../common/errors/index.js";
import { createScopedLogger } from "../../../common/logger/index.js";
import type { UpstreamToolCallResult } from "./upstream-http.driver.js";

const log = createScopedLogger("StdioProviderPool");

const MAX_STDERR_LINES = 80;
const BLOCKED_ENV_KEYS = new Set([
  "JWT_SECRET",
  "ENCRYPTION_KEY",
  "OIDC_CLIENT_SECRET",
  "DATABASE_URL",
  "METRICS_API_KEY",
  "ADMIN_PASSWORD",
]);

export interface StdioConnectionConfig {
  providerId: string;
  command: string;
  args: string[];
  cwd?: string | null;
  env: Record<string, string>;
  timeoutMs: number;
  idleTimeoutMs: number;
}

export interface ActiveStdioPoolProcess {
  providerId: string;
  transport: UpstreamTransport.STDIO;
  pid: number | null;
  connectedAt: number;
  lastUsedAt: number;
  idleTimeoutMs: number;
}

interface PooledStdioEntry {
  providerId: string;
  connectedAt: number;
  lastUsedAt: number;
  idleTimeoutMs: number;
  client: Client;
  transport: StdioClientTransport;
  fingerprint: string;
  idleTimer: NodeJS.Timeout | null;
  stderrLines: string[];
  closed: boolean;
}

function buildSanitizedEnv(
  customEnv: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (BLOCKED_ENV_KEYS.has(key)) continue;
    out[key] = value;
  }
  for (const [key, value] of Object.entries(customEnv)) {
    if (BLOCKED_ENV_KEYS.has(key)) continue;
    out[key] = value;
  }
  return out;
}

function computeFingerprint(config: StdioConnectionConfig): string {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        command: config.command,
        args: config.args,
        cwd: config.cwd ?? null,
        env: config.env,
      }),
    )
    .digest("hex");
}

class StdioProviderPoolImpl {
  private readonly pool = new Map<string, PooledStdioEntry>();
  private readonly pending = new Map<
    string,
    { promise: Promise<PooledStdioEntry>; fingerprint: string }
  >();
  private readonly generations = new Map<string, number>();
  private readonly lastStderr = new Map<string, string[]>();

  private getGeneration(providerId: string): number {
    return this.generations.get(providerId) ?? 0;
  }

  private bumpGeneration(providerId: string): number {
    const next = this.getGeneration(providerId) + 1;
    this.generations.set(providerId, next);
    return next;
  }

  private assertEnabled(): void {
    if (!CONFIG.ENABLE_STDIO_PROVIDERS) {
      throw new ForbiddenError(
        "Local stdio MCP providers are disabled (set ENABLE_STDIO_PROVIDERS=true to enable)",
      );
    }
  }

  private pushStderr(providerId: string, chunk: string): void {
    const lines = chunk
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter((l) => l.length > 0);
    if (lines.length === 0) return;

    const buf = this.lastStderr.get(providerId) ?? [];
    buf.push(...lines);
    if (buf.length > MAX_STDERR_LINES) {
      buf.splice(0, buf.length - MAX_STDERR_LINES);
    }
    this.lastStderr.set(providerId, buf);

    const entry = this.pool.get(providerId);
    if (entry) {
      entry.stderrLines = buf;
    }
  }

  private scheduleIdle(providerId: string, entry: PooledStdioEntry, idleMs: number): void {
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    if (entry.closed || this.pool.get(providerId) !== entry) {
      return;
    }
    const effectiveIdle = Math.max(5_000, idleMs || CONFIG.STDIO_IDLE_TIMEOUT_MS);
    entry.lastUsedAt = Date.now();
    entry.idleTimeoutMs = effectiveIdle;
    entry.idleTimer = setTimeout(() => {
      log.info({ providerId }, "Closing idle stdio MCP provider process");
      void this.evict(providerId);
    }, effectiveIdle);
    entry.idleTimer.unref();
  }

  private async getOrSpawn(
    config: StdioConnectionConfig,
  ): Promise<PooledStdioEntry> {
    this.assertEnabled();
    const fingerprint = computeFingerprint(config);

    const existing = this.pool.get(config.providerId);
    if (existing && !existing.closed && existing.fingerprint === fingerprint) {
      this.scheduleIdle(config.providerId, existing, config.idleTimeoutMs);
      return existing;
    }

    if (existing) {
      await this.evict(config.providerId);
    }

    const inflight = this.pending.get(config.providerId);
    if (inflight && inflight.fingerprint === fingerprint) {
      const entry = await inflight.promise;
      if (!entry.closed && entry.fingerprint === fingerprint) {
        this.scheduleIdle(config.providerId, entry, config.idleTimeoutMs);
        return entry;
      }
    }

    const gen = this.getGeneration(config.providerId);
    const spawnPromise = (async (): Promise<PooledStdioEntry> => {
      this.lastStderr.set(config.providerId, []);
      const transport = new StdioClientTransport({
        command: config.command,
        args: config.args,
        cwd: config.cwd || undefined,
        env: buildSanitizedEnv(config.env),
        stderr: "pipe",
      });

      if (transport.stderr) {
        transport.stderr.on("data", (buf: Buffer | string) => {
          this.pushStderr(config.providerId, buf.toString());
        });
      }

      const client = new Client(
        { name: "privatemcp-gateway", version: CONFIG.APP_VERSION },
        { capabilities: {} },
      );

      const now = Date.now();
      const effectiveIdle = Math.max(
        5_000,
        config.idleTimeoutMs || CONFIG.STDIO_IDLE_TIMEOUT_MS,
      );
      const entry: PooledStdioEntry = {
        providerId: config.providerId,
        connectedAt: now,
        lastUsedAt: now,
        idleTimeoutMs: effectiveIdle,
        client,
        transport,
        fingerprint,
        idleTimer: null,
        stderrLines: this.lastStderr.get(config.providerId) ?? [],
        closed: false,
      };

      transport.onclose = () => {
        entry.closed = true;
        if (entry.idleTimer) clearTimeout(entry.idleTimer);
        if (this.pool.get(config.providerId) === entry) {
          this.pool.delete(config.providerId);
        }
      };

      transport.onerror = (err) => {
        this.pushStderr(config.providerId, `[transport error] ${err.message}`);
      };

      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          client.connect(transport),
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
              reject(
                new Error(
                  `stdio MCP server '${config.command}' failed to initialize within ${config.timeoutMs}ms`,
                ),
              );
            }, config.timeoutMs);
            timer.unref();
          }),
        ]);
      } catch (err) {
        entry.closed = true;
        await client.close().catch(() => {});
        await transport.close().catch(() => {});
        throw err;
      } finally {
        if (timer) clearTimeout(timer);
      }

      if (this.getGeneration(config.providerId) !== gen || entry.closed) {
        entry.closed = true;
        await client.close().catch(() => {});
        await transport.close().catch(() => {});
        throw new Error(
          `stdio MCP process for '${config.providerId}' was cancelled while initializing`,
        );
      }

      this.pool.set(config.providerId, entry);
      this.scheduleIdle(config.providerId, entry, config.idleTimeoutMs);
      return entry;
    })();

    const pendingRecord = { promise: spawnPromise, fingerprint };
    this.pending.set(config.providerId, pendingRecord);
    try {
      return await spawnPromise;
    } finally {
      if (this.pending.get(config.providerId) === pendingRecord) {
        this.pending.delete(config.providerId);
      }
    }
  }

  private async withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            reject(
              new Error(`stdio MCP request timed out after ${timeoutMs}ms`),
            );
          }, timeoutMs);
          timer.unref();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async discoverTools(
    config: StdioConnectionConfig,
  ): Promise<DiscoveredUpstreamTool[]> {
    const entry = await this.getOrSpawn(config);
    this.scheduleIdle(config.providerId, entry, config.idleTimeoutMs);
    const res = await this.withTimeout(
      entry.client.listTools(),
      config.timeoutMs,
    );
    return (res.tools ?? []).map((t) => ({
      name: t.name,
      title: t.title,
      description: t.description,
      inputSchema:
        t.inputSchema && typeof t.inputSchema === "object"
          ? (t.inputSchema as Record<string, unknown>)
          : { type: "object", properties: {} },
      annotations: t.annotations
        ? {
            readOnlyHint: t.annotations.readOnlyHint,
            destructiveHint: t.annotations.destructiveHint,
            idempotentHint: t.annotations.idempotentHint,
            openWorldHint: t.annotations.openWorldHint,
          }
        : undefined,
    }));
  }

  async callTool(
    config: StdioConnectionConfig,
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<UpstreamToolCallResult> {
    const entry = await this.getOrSpawn(config);
    this.scheduleIdle(config.providerId, entry, config.idleTimeoutMs);
    const res = await this.withTimeout(
      entry.client.callTool({ name: toolName, arguments: args }),
      config.timeoutMs,
    );
    const structuredContent =
      res.structuredContent &&
      typeof res.structuredContent === "object" &&
      !Array.isArray(res.structuredContent)
        ? (res.structuredContent as Record<string, unknown>)
        : undefined;
    const content = Array.isArray(res.content)
      ? (res.content as Array<Record<string, unknown>>)
      : [
          {
            type: "text",
            text: JSON.stringify(
              structuredContent ?? res.toolResult ?? res,
              null,
              2,
            ),
          },
        ];
    return {
      content,
      ...(structuredContent !== undefined ? { structuredContent } : {}),
      isError: Boolean(res.isError),
    };
  }

  getStderrTail(providerId: string): string[] {
    return [...(this.lastStderr.get(providerId) ?? [])];
  }

  hasSession(providerId: string): boolean {
    const entry = this.pool.get(providerId);
    return Boolean(entry && !entry.closed);
  }

  listActiveSessions(): ActiveStdioPoolProcess[] {
    const processes: ActiveStdioPoolProcess[] = [];
    for (const entry of this.pool.values()) {
      if (entry.closed) continue;
      processes.push({
        providerId: entry.providerId,
        transport: UpstreamTransport.STDIO,
        pid: entry.transport.pid ?? null,
        connectedAt: entry.connectedAt,
        lastUsedAt: entry.lastUsedAt,
        idleTimeoutMs: entry.idleTimeoutMs,
      });
    }
    return processes.sort((a, b) => b.lastUsedAt - a.lastUsedAt);
  }

  async evict(providerId: string): Promise<void> {
    this.bumpGeneration(providerId);
    this.pending.delete(providerId);
    const entry = this.pool.get(providerId);
    if (!entry) return;
    this.pool.delete(providerId);
    entry.closed = true;
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    await entry.client.close().catch(() => {});
    await entry.transport.close().catch(() => {});
  }

  async shutdownAll(): Promise<void> {
    const ids = new Set([...this.pool.keys(), ...this.pending.keys()]);
    await Promise.all(Array.from(ids).map((id) => this.evict(id)));
  }
}

export const stdioProviderPool = new StdioProviderPoolImpl();
