import crypto from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  SSEClientTransport,
  SseError,
} from "@modelcontextprotocol/sdk/client/sse.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import {
  UpstreamAuthType,
  UpstreamTransport,
  type DiscoveredUpstreamTool,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { AppError } from "../../../common/errors/index.js";
import { createScopedLogger } from "../../../common/logger/index.js";
import {
  assertSafeUpstreamUrlSyntax,
  ssrfSafeFetch,
} from "./ssrf.js";

const log = createScopedLogger("UpstreamHttpPool");

const TERMINATE_SESSION_TIMEOUT_MS = 1_500;

export interface DecryptedHttpAuthConfig {
  authType: UpstreamAuthType;
  authHeaderName?: string | null;
  authSecret?: string;
  customHeaders?: Record<string, string>;
}

export interface UpstreamToolCallResult {
  content: Array<Record<string, unknown>>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

export interface UpstreamHttpConnectionConfig {
  providerId?: string;
  url: string;
  transport: UpstreamTransport.STREAMABLE_HTTP | UpstreamTransport.SSE;
  auth: DecryptedHttpAuthConfig;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
  idleTimeoutMs?: number;
}

export interface ActiveHttpPoolSession {
  providerId: string;
  transport: UpstreamTransport.STREAMABLE_HTTP | UpstreamTransport.SSE;
  connectedAt: number;
  lastUsedAt: number;
  idleTimeoutMs: number;
}

interface PooledHttpEntry {
  providerId: string | null;
  transportType: UpstreamTransport.STREAMABLE_HTTP | UpstreamTransport.SSE;
  connectedAt: number;
  lastUsedAt: number;
  idleTimeoutMs: number;
  client: Client;
  transport: StreamableHTTPClientTransport | SSEClientTransport;
  fingerprint: string;
  idleTimer: NodeJS.Timeout | null;
  closed: boolean;
  closePromise?: Promise<void>;
}

function buildUpstreamHeaders(
  auth: DecryptedHttpAuthConfig,
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (auth.authType === UpstreamAuthType.BEARER && auth.authSecret) {
    headers.Authorization = `Bearer ${auth.authSecret}`;
  } else if (
    auth.authType === UpstreamAuthType.API_KEY_HEADER &&
    auth.authSecret
  ) {
    const headerName = auth.authHeaderName?.trim() || "X-API-Key";
    headers[headerName] = auth.authSecret;
  } else if (
    auth.authType === UpstreamAuthType.CUSTOM_HEADERS &&
    auth.customHeaders
  ) {
    for (const [k, v] of Object.entries(auth.customHeaders)) {
      if (k.trim()) headers[k.trim()] = v;
    }
  }
  return headers;
}

function computeFingerprint(config: UpstreamHttpConnectionConfig): string {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        url: config.url,
        transport: config.transport,
        auth: config.auth,
        allowPrivateNetwork: config.allowPrivateNetwork,
        timeoutMs: config.timeoutMs,
      }),
    )
    .digest("hex");
}

function resolvePoolKey(
  config: UpstreamHttpConnectionConfig,
  fingerprint: string,
): string {
  return config.providerId ? config.providerId : `anon:${fingerprint}`;
}

function isRetryableSessionError(err: unknown, entry: PooledHttpEntry): boolean {
  if (err instanceof AppError) {
    return false;
  }
  if (err instanceof StreamableHTTPError) {
    if (err.code === 401 || err.code === 403) return false;
    if (err.code === 404 || err.code === 410) return true;
    if (err.code === 400 && /session/i.test(err.message)) return true;
    return false;
  }
  if (err instanceof SseError) {
    if (err.code === 401 || err.code === 403) return false;
    return err.code === 404 || err.code === 410 || err.code === undefined;
  }
  if (err instanceof McpError) {
    return err.code === ErrorCode.ConnectionClosed;
  }
  if (entry.closed) {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return /not connected|connection closed|transport.*closed|session.*(not found|expired|invalid)|unknown session|fetch failed|econnreset|socket.*closed/i.test(
    msg,
  );
}

function closePooledEntry(entry: PooledHttpEntry): Promise<void> {
  if (entry.closePromise) {
    return entry.closePromise;
  }

  entry.closed = true;
  if (entry.idleTimer) {
    clearTimeout(entry.idleTimer);
    entry.idleTimer = null;
  }

  entry.closePromise = (async () => {
    if (
      entry.transport instanceof StreamableHTTPClientTransport &&
      entry.transport.sessionId
    ) {
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          entry.transport.terminateSession().catch(() => {}),
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, TERMINATE_SESSION_TIMEOUT_MS);
            timer.unref();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }

    await entry.client.close().catch(() => {});
    await entry.transport.close().catch(() => {});
  })();

  return entry.closePromise;
}

export function createHeaderInjectingFetch(
  extraHeaders: Record<string, string>,
  timeoutMs: number,
  allowPrivateNetwork: boolean,
  expectedOrigin: string,
): FetchLike {
  return async (input, init) => {
    const targetUrl =
      typeof input === "string" ? input : input.toString();

    const parsedTarget = assertSafeUpstreamUrlSyntax(
      targetUrl,
      allowPrivateNetwork,
    );
    if (!allowPrivateNetwork && parsedTarget.origin !== expectedOrigin) {
      throw new AppError(
        `Upstream cross-origin target '${parsedTarget.origin}' blocked by SSRF protection`,
        400,
        "SSRF_BLOCKED",
      );
    }

    const mergedHeaders = new Headers(init?.headers);
    for (const [key, value] of Object.entries(extraHeaders)) {
      if (!mergedHeaders.has(key)) {
        mergedHeaders.set(key, value);
      }
    }

    const method = (init?.method ?? "GET").toUpperCase();
    const accept = (mergedHeaders.get("accept") ?? "").toLowerCase();
    const isPersistentSseGet =
      method === "GET" && accept.includes("text/event-stream");

    const signal = isPersistentSseGet
      ? init?.signal
      : init?.signal
        ? AbortSignal.any([init.signal, AbortSignal.timeout(timeoutMs)])
        : AbortSignal.timeout(timeoutMs);

    if (!allowPrivateNetwork) {
      return ssrfSafeFetch(input, {
        ...init,
        headers: mergedHeaders,
        redirect: "error",
        signal,
      });
    }

    return fetch(input, {
      ...init,
      headers: mergedHeaders,
      redirect: "error",
      signal,
    });
  };
}

class UpstreamHttpPoolImpl {
  private readonly pool = new Map<string, PooledHttpEntry>();
  private readonly pending = new Map<
    string,
    { promise: Promise<PooledHttpEntry>; fingerprint: string }
  >();
  private readonly generations = new Map<string, number>();

  private getGeneration(key: string): number {
    return this.generations.get(key) ?? 0;
  }

  private bumpGeneration(key: string): number {
    const next = this.getGeneration(key) + 1;
    this.generations.set(key, next);
    return next;
  }

  private scheduleIdle(
    key: string,
    entry: PooledHttpEntry,
    idleMs?: number,
  ): void {
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    if (entry.closed || this.pool.get(key) !== entry) {
      return;
    }
    const effectiveIdle = Math.max(
      50,
      idleMs && idleMs > 0 ? idleMs : CONFIG.UPSTREAM_HTTP_IDLE_TIMEOUT_MS,
    );
    entry.lastUsedAt = Date.now();
    entry.idleTimeoutMs = effectiveIdle;
    entry.idleTimer = setTimeout(() => {
      log.info({ providerId: key }, "Closing idle HTTP/SSE MCP upstream session");
      void this.evictEntry(key, entry);
    }, effectiveIdle);
    entry.idleTimer.unref();
  }

  private async withTimeout<T>(
    promise: Promise<T>,
    timeoutMs: number,
  ): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            reject(
              new Error(`Upstream MCP request timed out after ${timeoutMs}ms`),
            );
          }, timeoutMs);
          timer.unref();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private async getOrConnect(
    config: UpstreamHttpConnectionConfig,
  ): Promise<{ entry: PooledHttpEntry; reused: boolean; key: string }> {
    const fingerprint = computeFingerprint(config);
    const key = resolvePoolKey(config, fingerprint);

    const existing = this.pool.get(key);
    if (existing && !existing.closed && existing.fingerprint === fingerprint) {
      this.scheduleIdle(key, existing, config.idleTimeoutMs);
      return { entry: existing, reused: true, key };
    }

    if (existing) {
      await this.evictEntry(key, existing);
    }

    const inflight = this.pending.get(key);
    if (inflight && inflight.fingerprint === fingerprint) {
      const entry = await inflight.promise;
      if (!entry.closed && entry.fingerprint === fingerprint) {
        this.scheduleIdle(key, entry, config.idleTimeoutMs);
        return { entry, reused: false, key };
      }
    }

    const gen = this.getGeneration(key);
    const connectPromise = (async (): Promise<PooledHttpEntry> => {
      const safeUrl = assertSafeUpstreamUrlSyntax(
        config.url,
        config.allowPrivateNetwork,
      );
      const headers = buildUpstreamHeaders(config.auth);
      const customFetch = createHeaderInjectingFetch(
        headers,
        config.timeoutMs,
        config.allowPrivateNetwork,
        safeUrl.origin,
      );

      const client = new Client(
        { name: "privatemcp-gateway", version: CONFIG.APP_VERSION },
        { capabilities: {} },
      );

      const transport =
        config.transport === UpstreamTransport.SSE
          ? new SSEClientTransport(safeUrl, {
              fetch: customFetch,
              requestInit: { headers },
            })
          : new StreamableHTTPClientTransport(safeUrl, {
              fetch: customFetch,
              requestInit: { headers },
            });

      const now = Date.now();
      const effectiveIdle = Math.max(
        50,
        config.idleTimeoutMs && config.idleTimeoutMs > 0
          ? config.idleTimeoutMs
          : CONFIG.UPSTREAM_HTTP_IDLE_TIMEOUT_MS,
      );
      const entry: PooledHttpEntry = {
        providerId: config.providerId ?? null,
        transportType: config.transport,
        connectedAt: now,
        lastUsedAt: now,
        idleTimeoutMs: effectiveIdle,
        client,
        transport,
        fingerprint,
        idleTimer: null,
        closed: false,
      };

      transport.onclose = () => {
        entry.closed = true;
        if (entry.idleTimer) {
          clearTimeout(entry.idleTimer);
          entry.idleTimer = null;
        }
        if (this.pool.get(key) === entry) {
          this.pool.delete(key);
        }
      };

      transport.onerror = (err) => {
        log.debug(
          { providerId: key, err: err.message },
          "Upstream HTTP/SSE transport error",
        );
        if (config.transport === UpstreamTransport.SSE) {
          void this.evictEntry(key, entry);
        }
      };

      try {
        await this.withTimeout(client.connect(transport), config.timeoutMs);
      } catch (err) {
        await closePooledEntry(entry);
        throw err;
      }

      if (this.getGeneration(key) !== gen || entry.closed) {
        await closePooledEntry(entry);
        throw new Error(
          `Upstream MCP connection for '${key}' was cancelled while initializing`,
        );
      }

      this.pool.set(key, entry);
      this.scheduleIdle(key, entry, config.idleTimeoutMs);
      return entry;
    })();

    const pendingRecord = { promise: connectPromise, fingerprint };
    this.pending.set(key, pendingRecord);
    try {
      const entry = await connectPromise;
      return { entry, reused: false, key };
    } finally {
      if (this.pending.get(key) === pendingRecord) {
        this.pending.delete(key);
      }
    }
  }

  private async evictEntry(key: string, entry: PooledHttpEntry): Promise<void> {
    if (this.pool.get(key) === entry) {
      this.pool.delete(key);
    }
    await closePooledEntry(entry);
  }

  private async executeWithReconnect<T>(
    config: UpstreamHttpConnectionConfig,
    fn: (client: Client) => Promise<T>,
  ): Promise<T> {
    const { entry, reused, key } = await this.getOrConnect(config);

    try {
      const result = await this.withTimeout(fn(entry.client), config.timeoutMs);
      this.scheduleIdle(key, entry, config.idleTimeoutMs);
      return result;
    } catch (err) {
      const shouldRetry = isRetryableSessionError(err, entry);
      if (shouldRetry || entry.closed) {
        await this.evictEntry(key, entry);
      }
      if (!reused || !shouldRetry) {
        throw err;
      }

      log.info(
        { providerId: key },
        "Reconnecting expired/dropped HTTP/SSE upstream MCP session",
      );
      const fresh = await this.getOrConnect(config);
      try {
        const result = await this.withTimeout(
          fn(fresh.entry.client),
          config.timeoutMs,
        );
        this.scheduleIdle(fresh.key, fresh.entry, config.idleTimeoutMs);
        return result;
      } catch (retryErr) {
        if (isRetryableSessionError(retryErr, fresh.entry) || fresh.entry.closed) {
          await this.evictEntry(fresh.key, fresh.entry);
        }
        throw retryErr;
      }
    }
  }

  async discoverTools(
    config: UpstreamHttpConnectionConfig,
  ): Promise<DiscoveredUpstreamTool[]> {
    return this.executeWithReconnect(config, async (client) => {
      const res = await client.listTools();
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
    });
  }

  async callTool(
    config: UpstreamHttpConnectionConfig,
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<UpstreamToolCallResult> {
    return this.executeWithReconnect(config, async (client) => {
      const res = await client.callTool({
        name: toolName,
        arguments: args,
      });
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
    });
  }

  hasSession(providerId: string): boolean {
    const entry = this.pool.get(providerId);
    return Boolean(entry && !entry.closed);
  }

  getPoolSize(): number {
    return this.pool.size;
  }

  listActiveSessions(): ActiveHttpPoolSession[] {
    const sessions: ActiveHttpPoolSession[] = [];
    for (const [key, entry] of this.pool.entries()) {
      if (entry.closed) continue;
      const providerId = entry.providerId ?? (key.startsWith("anon:") ? null : key);
      if (!providerId) continue;
      sessions.push({
        providerId,
        transport: entry.transportType,
        connectedAt: entry.connectedAt,
        lastUsedAt: entry.lastUsedAt,
        idleTimeoutMs: entry.idleTimeoutMs,
      });
    }
    return sessions.sort((a, b) => b.lastUsedAt - a.lastUsedAt);
  }

  async evict(providerId: string): Promise<void> {
    this.bumpGeneration(providerId);
    this.pending.delete(providerId);
    const entry = this.pool.get(providerId);
    if (entry) {
      this.pool.delete(providerId);
      await closePooledEntry(entry);
    }
  }

  async shutdownAll(): Promise<void> {
    const allKeys = new Set([
      ...this.pool.keys(),
      ...this.pending.keys(),
    ]);
    await Promise.all(Array.from(allKeys).map((id) => this.evict(id)));
  }
}

export const upstreamHttpPool = new UpstreamHttpPoolImpl();

export class UpstreamHttpDriver {
  static async discoverTools(
    config: UpstreamHttpConnectionConfig,
  ): Promise<DiscoveredUpstreamTool[]> {
    return upstreamHttpPool.discoverTools(config);
  }

  static async callTool(
    config: UpstreamHttpConnectionConfig,
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<UpstreamToolCallResult> {
    return upstreamHttpPool.callTool(config, toolName, args);
  }
}
