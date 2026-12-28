import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  UpstreamAuthType,
  UpstreamTransport,
  type DiscoveredUpstreamTool,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { AppError } from "../../../common/errors/index.js";
import { assertSafeUpstreamUrl } from "./ssrf.js";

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
  url: string;
  transport: UpstreamTransport.STREAMABLE_HTTP | UpstreamTransport.SSE;
  auth: DecryptedHttpAuthConfig;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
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

export function createHeaderInjectingFetch(
  extraHeaders: Record<string, string>,
  timeoutMs: number,
  allowPrivateNetwork: boolean,
  expectedOrigin: string,
): FetchLike {
  return async (input, init) => {
    const targetUrl =
      typeof input === "string" ? input : input.toString();

    const parsedTarget = await assertSafeUpstreamUrl(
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
    const signal = init?.signal
      ? AbortSignal.any([init.signal, AbortSignal.timeout(timeoutMs)])
      : AbortSignal.timeout(timeoutMs);
    return fetch(input, {
      ...init,
      headers: mergedHeaders,
      redirect: "error",
      signal,
    });
  };
}

async function withUpstreamHttpClient<T>(
  config: UpstreamHttpConnectionConfig,
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const safeUrl = await assertSafeUpstreamUrl(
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

  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(
        new Error(
          `Upstream MCP request timed out after ${config.timeoutMs}ms`,
        ),
      );
    }, config.timeoutMs);
    timer.unref();
  });

  try {
    await Promise.race([client.connect(transport), timeoutPromise]);
    return await Promise.race([fn(client), timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
    await client.close().catch(() => {});
    await transport.close().catch(() => {});
  }
}

export class UpstreamHttpDriver {
  static async discoverTools(
    config: UpstreamHttpConnectionConfig,
  ): Promise<DiscoveredUpstreamTool[]> {
    return withUpstreamHttpClient(config, async (client) => {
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

  static async callTool(
    config: UpstreamHttpConnectionConfig,
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<UpstreamToolCallResult> {
    return withUpstreamHttpClient(config, async (client) => {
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
}
