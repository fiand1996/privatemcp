import { desc, eq } from "drizzle-orm";
import {
  EndpointToolFilterMode,
  SseEventType,
  type BuiltinEndpointSummary,
  type EndpointsListResponse,
  type McpEndpointRecord,
  type McpToolDescriptor,
  type ProviderEndpointSummary,
} from "@repo/contracts";
import { db } from "../../../common/db/index.js";
import { CONFIG } from "../../../common/config/index.js";
import { randomId } from "../../../common/crypto/index.js";
import { AppError, NotFoundError } from "../../../common/errors/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import { mcpEndpoints } from "../schema/endpoints.schema.js";
import {
  normalizeCustomDomain,
  type CreateEndpointDto,
  type UpdateEndpointDto,
} from "../dto/endpoints.dto.js";

type EndpointRow = typeof mcpEndpoints.$inferSelect;

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function getPublicScheme(): "https" | "http" {
  return CONFIG.PUBLIC_URL.startsWith("https://") ? "https" : "http";
}

export function getPrimaryHostname(): string | null {
  try {
    return new URL(CONFIG.PUBLIC_URL).hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function matchesToolFilter(
  toolName: string,
  filterMode: EndpointToolFilterMode,
  toolList: string[],
  originalName?: string,
): boolean {
  if (filterMode === EndpointToolFilterMode.ALL) return true;
  const set = new Set(toolList);
  const matched =
    set.has(toolName) || (originalName ? set.has(originalName) : false);
  if (filterMode === EndpointToolFilterMode.ALLOWLIST) {
    return matched;
  }
  return !matched;
}

function countEffectiveTools(
  allTools: McpToolDescriptor[],
  params: {
    readonlyOnly: boolean;
    providerIds: string[];
    toolFilterMode: EndpointToolFilterMode;
    toolList: string[];
  },
): number {
  const providerSet =
    params.providerIds.length > 0 ? new Set(params.providerIds) : null;

  return allTools.filter((tool) => {
    if (providerSet && !providerSet.has(tool.moduleId)) return false;
    if (params.readonlyOnly && !tool.readonlyAvailable) return false;
    return matchesToolFilter(
      tool.name,
      params.toolFilterMode,
      params.toolList,
    );
  }).length;
}

function toRecord(
  row: EndpointRow,
  allTools: McpToolDescriptor[],
): McpEndpointRecord {
  const providerIds = safeJsonParse<string[]>(row.providerIdsJson, []);
  const toolList = safeJsonParse<string[]>(row.toolListJson, []);
  const customDomains = safeJsonParse<string[]>(row.customDomainsJson, []);
  const scheme = getPublicScheme();
  const toolCount = countEffectiveTools(allTools, {
    readonlyOnly: row.readonlyOnly,
    providerIds,
    toolFilterMode: row.toolFilterMode,
    toolList,
  });

  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    enabled: row.enabled,
    readonlyOnly: row.readonlyOnly,
    providerIds,
    toolFilterMode: row.toolFilterMode,
    toolList,
    toolCount,
    customDomains,
    customDomainUrls: customDomains.map((host) => `${scheme}://${host}/mcp`),
    url: `${CONFIG.PUBLIC_URL}/mcp/${row.slug}`,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toResolvedConfig(row: EndpointRow): ResolvedEndpointConfig {
  return {
    slug: row.slug,
    name: row.name,
    readonlyOnly: row.readonlyOnly,
    providerIds: safeJsonParse<string[]>(row.providerIdsJson, []),
    toolFilterMode: row.toolFilterMode,
    toolList: safeJsonParse<string[]>(row.toolListJson, []),
    customDomains: safeJsonParse<string[]>(row.customDomainsJson, []),
    isBuiltin: false,
    resourceUrl: `${CONFIG.PUBLIC_URL}/mcp/${row.slug}`,
  };
}

export interface ResolvedEndpointConfig {
  slug: string;
  name: string;
  readonlyOnly: boolean;
  providerIds: string[];
  toolFilterMode: EndpointToolFilterMode;
  toolList: string[];
  customDomains: string[];
  isBuiltin: boolean;
  resourceUrl: string;
}

export interface CustomDomainLookupResult {
  hostname: string;
  enabled: boolean;
  endpoint: ResolvedEndpointConfig;
}

export interface ResolvedResourceTarget {
  slug: string;
  readonlyOnly: boolean;
  customDomain: string | null;
  origin: string;
  resourceUrl: string;
}

function assertCustomDomainsAvailable(
  domains: string[],
  excludeEndpointId?: string,
): void {
  if (domains.length === 0) return;

  const primaryHost = getPrimaryHostname();
  for (const domain of domains) {
    if (primaryHost && domain === primaryHost) {
      throw new AppError(
        `Custom domain '${domain}' cannot match the primary dashboard hostname`,
        400,
        "RESERVED_DOMAIN",
      );
    }
  }

  const allRows = db.select().from(mcpEndpoints).all();
  for (const row of allRows) {
    if (excludeEndpointId && row.id === excludeEndpointId) continue;
    const existingDomains = safeJsonParse<string[]>(row.customDomainsJson, []);
    for (const domain of domains) {
      if (existingDomains.includes(domain)) {
        throw new AppError(
          `Custom domain '${domain}' is already assigned to endpoint '/mcp/${row.slug}'`,
          409,
          "DUPLICATE_DOMAIN",
        );
      }
    }
  }
}

export class EndpointsService {
  static list(): EndpointsListResponse {
    const allTools = McpService.getToolCatalog();
    const readonlyCount = allTools.filter((t) => t.readonlyAvailable).length;

    const builtins: BuiltinEndpointSummary[] = [
      {
        slug: "mcp",
        name: "Default Full Access",
        description:
          "Global MCP endpoint exposing all enabled built-in modules and upstream providers.",
        readonlyOnly: false,
        url: `${CONFIG.PUBLIC_URL}/mcp`,
        toolCount: allTools.length,
      },
      {
        slug: "mcp-readonly",
        name: "Default Read-Only",
        description:
          "Global read-only MCP endpoint limited to read-only tools across providers.",
        readonlyOnly: true,
        url: `${CONFIG.PUBLIC_URL}/mcp-readonly`,
        toolCount: readonlyCount,
      },
    ];

    const rows = db
      .select()
      .from(mcpEndpoints)
      .orderBy(desc(mcpEndpoints.createdAt))
      .all();

    const customItems = rows.map((row) => toRecord(row, allTools));
    const customSlugSet = new Set(customItems.map((c) => c.slug));

    const providerEndpoints: ProviderEndpointSummary[] =
      McpService.listModules()
        .filter((mod) => !customSlugSet.has(mod.id))
        .map((mod) => ({
          slug: mod.id,
          name: mod.name,
          description: mod.description,
          kind: mod.kind,
          url: `${CONFIG.PUBLIC_URL}/mcp/${mod.id}`,
          toolCount: mod.toolCount,
          overriddenByCustom: false,
        }));

    return {
      builtins,
      providerEndpoints,
      items: customItems,
    };
  }

  static getById(id: string): McpEndpointRecord {
    const row = db
      .select()
      .from(mcpEndpoints)
      .where(eq(mcpEndpoints.id, id))
      .get();
    if (!row) {
      throw new NotFoundError(`Endpoint '${id}' not found`);
    }
    return toRecord(row, McpService.getToolCatalog());
  }

  static getBySlug(slug: string): McpEndpointRecord | null {
    const normalized = slug.trim().toLowerCase();
    const row = db
      .select()
      .from(mcpEndpoints)
      .where(eq(mcpEndpoints.slug, normalized))
      .get();
    if (!row) return null;
    return toRecord(row, McpService.getToolCatalog());
  }

  static findByCustomDomain(hostname: string): CustomDomainLookupResult | null {
    const normalized = normalizeCustomDomain(hostname);
    if (!normalized) return null;

    const rows = db.select().from(mcpEndpoints).all();
    for (const row of rows) {
      const domains = safeJsonParse<string[]>(row.customDomainsJson, []);
      if (domains.includes(normalized)) {
        return {
          hostname: normalized,
          enabled: row.enabled,
          endpoint: toResolvedConfig(row),
        };
      }
    }
    return null;
  }

  static getActiveBySlug(slug: string): ResolvedEndpointConfig {
    const normalized = slug.trim().toLowerCase();
    const row = db
      .select()
      .from(mcpEndpoints)
      .where(eq(mcpEndpoints.slug, normalized))
      .get();

    // Explicit custom endpoint takes priority (even when disabled)
    if (row) {
      if (!row.enabled) {
        throw new NotFoundError(
          `MCP endpoint '/mcp/${normalized}' is disabled`,
        );
      }
      return toResolvedConfig(row);
    }

    // Automatic fallback: any enabled built-in module or upstream provider is directly usable via /mcp/<provider-slug>
    const providerMod = McpService.listModules().find(
      (mod) => mod.id.toLowerCase() === normalized,
    );
    if (providerMod) {
      return {
        slug: providerMod.id,
        name: providerMod.name,
        readonlyOnly: false,
        providerIds: [providerMod.id],
        toolFilterMode: EndpointToolFilterMode.ALL,
        toolList: [],
        customDomains: [],
        isBuiltin: false,
        resourceUrl: `${CONFIG.PUBLIC_URL}/mcp/${providerMod.id}`,
      };
    }

    throw new NotFoundError(
      `MCP endpoint '/mcp/${normalized}' not found or disabled`,
    );
  }

  static resolveBySlugOrBuiltin(
    slug: string | null | undefined,
  ): ResolvedEndpointConfig | null {
    if (!slug || slug === "mcp") {
      return {
        slug: "mcp",
        name: "Default Full Access",
        readonlyOnly: false,
        providerIds: [],
        toolFilterMode: EndpointToolFilterMode.ALL,
        toolList: [],
        customDomains: [],
        isBuiltin: true,
        resourceUrl: `${CONFIG.PUBLIC_URL}/mcp`,
      };
    }
    if (slug === "mcp-readonly") {
      return {
        slug: "mcp-readonly",
        name: "Default Read-Only",
        readonlyOnly: true,
        providerIds: [],
        toolFilterMode: EndpointToolFilterMode.ALL,
        toolList: [],
        customDomains: [],
        isBuiltin: true,
        resourceUrl: `${CONFIG.PUBLIC_URL}/mcp-readonly`,
      };
    }
    try {
      return EndpointsService.getActiveBySlug(slug);
    } catch {
      return null;
    }
  }

  static resolveResourceTarget(
    resource: string | null | undefined,
  ): ResolvedResourceTarget | null {
    if (!resource) return null;
    try {
      const normalized = resource.trim().replace(/\/+$/, "");
      const parsed = new URL(normalized);
      const hostname = parsed.hostname.toLowerCase();
      const pathname = parsed.pathname.replace(/\/+$/, "");

      // 1. Check if the resource URL targets a configured Endpoint Custom Domain
      const customMatch = EndpointsService.findByCustomDomain(hostname);
      if (customMatch) {
        if (!customMatch.enabled) return null;
        if (
          pathname === "" ||
          pathname === "/mcp" ||
          pathname === `/mcp/${customMatch.endpoint.slug}`
        ) {
          return {
            slug: customMatch.endpoint.slug,
            readonlyOnly: customMatch.endpoint.readonlyOnly,
            customDomain: customMatch.hostname,
            origin: parsed.origin,
            resourceUrl: `${parsed.origin}/mcp`,
          };
        }
        return null;
      }

      // 2. Standard primary-host resource URLs (/mcp, /mcp-readonly, /mcp/:slug)
      if (pathname === "/mcp") {
        return {
          slug: "mcp",
          readonlyOnly: false,
          customDomain: null,
          origin: parsed.origin,
          resourceUrl: `${parsed.origin}/mcp`,
        };
      }
      if (pathname === "/mcp-readonly") {
        return {
          slug: "mcp-readonly",
          readonlyOnly: true,
          customDomain: null,
          origin: parsed.origin,
          resourceUrl: `${parsed.origin}/mcp-readonly`,
        };
      }
      if (pathname.startsWith("/mcp/")) {
        const rest = pathname.slice(5);
        if (rest && !rest.includes("/")) {
          const slug = rest.toLowerCase();
          const ep = EndpointsService.resolveBySlugOrBuiltin(slug);
          if (!ep) return null;
          return {
            slug: ep.slug,
            readonlyOnly: ep.readonlyOnly,
            customDomain: null,
            origin: parsed.origin,
            resourceUrl: `${parsed.origin}/mcp/${ep.slug}`,
          };
        }
      }
      return null;
    } catch {
      return null;
    }
  }

  static parseResourceSlug(resource: string | null | undefined): string | null {
    const resolved = EndpointsService.resolveResourceTarget(resource);
    if (resolved) return resolved.slug;

    // Fallback for historical/deleted slugs stored in audit/token records
    if (!resource) return null;
    try {
      const parsed = new URL(resource.trim().replace(/\/+$/, ""));
      const pathname = parsed.pathname.replace(/\/+$/, "");
      if (pathname === "/mcp") return "mcp";
      if (pathname === "/mcp-readonly") return "mcp-readonly";
      if (pathname.startsWith("/mcp/")) {
        const rest = pathname.slice(5);
        if (rest && !rest.includes("/")) return rest.toLowerCase();
      }
      return null;
    } catch {
      return null;
    }
  }

  static create(input: CreateEndpointDto): McpEndpointRecord {
    const existing = db
      .select({ id: mcpEndpoints.id })
      .from(mcpEndpoints)
      .where(eq(mcpEndpoints.slug, input.slug))
      .get();
    if (existing) {
      throw new AppError(
        `Endpoint slug '${input.slug}' already exists`,
        409,
        "DUPLICATE_SLUG",
      );
    }

    const uniqueDomains = Array.from(new Set(input.customDomains ?? []));
    assertCustomDomainsAvailable(uniqueDomains);

    const now = Date.now();
    const id = randomId("ep");
    const uniqueProviders = Array.from(new Set(input.providerIds));
    const uniqueTools = Array.from(new Set(input.toolList));

    const created = db.transaction((tx) => {
      tx.insert(mcpEndpoints)
        .values({
          id,
          slug: input.slug,
          name: input.name,
          description: input.description,
          enabled: input.enabled,
          readonlyOnly: input.readonlyOnly,
          providerIdsJson: JSON.stringify(uniqueProviders),
          toolFilterMode: input.toolFilterMode,
          toolListJson: JSON.stringify(uniqueTools),
          customDomainsJson: JSON.stringify(uniqueDomains),
          createdAt: now,
          updatedAt: now,
        })
        .run();

      return tx
        .select()
        .from(mcpEndpoints)
        .where(eq(mcpEndpoints.id, id))
        .get()!;
    });

    const record = toRecord(created, McpService.getToolCatalog());
    sseManager.broadcast(SseEventType.ENDPOINT_UPDATED, {
      id: record.id,
      slug: record.slug,
      action: "created",
    });
    return record;
  }

  static update(id: string, input: UpdateEndpointDto): McpEndpointRecord {
    const existing = db
      .select()
      .from(mcpEndpoints)
      .where(eq(mcpEndpoints.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Endpoint '${id}' not found`);
    }

    const nextDomains =
      input.customDomains !== undefined
        ? Array.from(new Set(input.customDomains))
        : undefined;
    if (nextDomains !== undefined) {
      assertCustomDomainsAvailable(nextDomains, id);
    }

    const now = Date.now();
    const updated = db.transaction((tx) => {
      tx.update(mcpEndpoints)
        .set({
          name: input.name ?? existing.name,
          description:
            input.description !== undefined
              ? input.description
              : existing.description,
          enabled:
            input.enabled !== undefined ? input.enabled : existing.enabled,
          readonlyOnly:
            input.readonlyOnly !== undefined
              ? input.readonlyOnly
              : existing.readonlyOnly,
          providerIdsJson:
            input.providerIds !== undefined
              ? JSON.stringify(Array.from(new Set(input.providerIds)))
              : existing.providerIdsJson,
          toolFilterMode: input.toolFilterMode ?? existing.toolFilterMode,
          toolListJson:
            input.toolList !== undefined
              ? JSON.stringify(Array.from(new Set(input.toolList)))
              : existing.toolListJson,
          customDomainsJson:
            nextDomains !== undefined
              ? JSON.stringify(nextDomains)
              : existing.customDomainsJson,
          updatedAt: now,
        })
        .where(eq(mcpEndpoints.id, id))
        .run();

      return tx
        .select()
        .from(mcpEndpoints)
        .where(eq(mcpEndpoints.id, id))
        .get()!;
    });

    const record = toRecord(updated, McpService.getToolCatalog());
    sseManager.broadcast(SseEventType.ENDPOINT_UPDATED, {
      id: record.id,
      slug: record.slug,
      action: "updated",
    });
    return record;
  }

  static remove(id: string): void {
    const existing = db
      .select()
      .from(mcpEndpoints)
      .where(eq(mcpEndpoints.id, id))
      .get();
    if (!existing) {
      throw new NotFoundError(`Endpoint '${id}' not found`);
    }

    db.transaction((tx) => {
      tx.delete(mcpEndpoints).where(eq(mcpEndpoints.id, id)).run();
    });

    sseManager.broadcast(SseEventType.ENDPOINT_UPDATED, {
      id,
      slug: existing.slug,
      action: "deleted",
    });
  }
}
