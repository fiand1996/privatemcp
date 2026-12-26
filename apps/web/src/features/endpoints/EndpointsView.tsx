import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Blocks,
  Check,
  CheckSquare,
  Copy,
  Edit3,
  Globe,
  Plus,
  RefreshCw,
  Route,
  Square,
  Trash2,
  Wrench,
} from "lucide-react";
import {
  EndpointToolFilterMode,
  SseEventType,
  UserRole,
  type BuiltinEndpointSummary,
  type DashboardSummary,
  type EndpointsListResponse,
  type McpEndpointRecord,
  type McpModuleDescriptor,
  type McpToolDescriptor,
  type ProviderEndpointSummary,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useAuth } from "../../context/AuthContext";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { ConfirmDialog } from "../../common/components/ui/ConfirmDialog";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { Input, Textarea } from "../../common/components/ui/Input";
import { Modal } from "../../common/components/ui/Modal";
import { SearchInput } from "../../common/components/ui/SearchInput";
import { PageHeader, Section } from "../../common/components/ui/Section";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .replace(/-+/g, "-")
    .slice(0, 48);
}

function getToolCountTone(toolCount: number): {
  variant: "success" | "warning" | "danger";
  label: string;
} {
  if (toolCount <= 20) {
    return { variant: "success", label: "Good size" };
  }
  if (toolCount <= 30) {
    return { variant: "warning", label: "Large" };
  }
  return { variant: "danger", label: "Too many tools" };
}

export function EndpointsView() {
  const { user, config } = useAuth();
  const toast = useToast();
  const isAdmin = user?.role === UserRole.ADMIN;

  const [builtins, setBuiltins] = useState<BuiltinEndpointSummary[]>([]);
  const [providerEndpoints, setProviderEndpoints] = useState<
    ProviderEndpointSummary[]
  >([]);
  const [endpoints, setEndpoints] = useState<McpEndpointRecord[]>([]);
  const [modules, setModules] = useState<McpModuleDescriptor[]>([]);
  const [allTools, setAllTools] = useState<McpToolDescriptor[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Delete confirmation dialog
  const [deletingTarget, setDeletingTarget] =
    useState<McpEndpointRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Create / Edit Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<McpEndpointRecord | null>(null);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [description, setDescription] = useState("");
  const [readonlyOnly, setReadonlyOnly] = useState(false);
  const [providerIds, setProviderIds] = useState<string[]>([]);
  const [toolFilterMode, setToolFilterMode] = useState<EndpointToolFilterMode>(
    EndpointToolFilterMode.ALL,
  );
  const [toolList, setToolList] = useState<string[]>([]);
  const [customDomainsText, setCustomDomainsText] = useState("");
  const [toolSearch, setToolSearch] = useState("");
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const loadData = useCallback(async (withSpinner = false) => {
    if (withSpinner) setRefreshing(true);
    try {
      const [epRes, sumRes] = await Promise.all([
        apiRequest<EndpointsListResponse>("/endpoints"),
        apiRequest<DashboardSummary>("/dashboard/summary"),
      ]);
      setBuiltins(epRes.builtins);
      setProviderEndpoints(epRes.providerEndpoints ?? []);
      setEndpoints(epRes.items);
      setModules(sumRes.modules);
      setAllTools(sumRes.tools);
    } finally {
      setLoading(false);
      if (withSpinner) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useSSE({
    [SseEventType.ENDPOINT_UPDATED]: () => void loadData(),
    [SseEventType.PROVIDER_UPDATED]: () => void loadData(),
  });

  const baseOrigin = useMemo(() => {
    const raw = config?.issuerUrl || window.location.origin;
    return raw.replace(/\/+$/, "");
  }, [config?.issuerUrl]);

  const copyText = (id: string, value: string, toastTitle = "Copied") => {
    void navigator.clipboard.writeText(value);
    setCopiedId(id);
    toast.success(toastTitle);
    window.setTimeout(() => setCopiedId(null), 1500);
  };

  const copyClientJson = (id: string, slugKey: string, url: string) => {
    const snippet = JSON.stringify(
      {
        mcpServers: {
          [`privatemcp-${slugKey}`]: {
            url,
            headers: {
              Authorization: "Bearer pmcp_k_YOUR_API_KEY",
            },
          },
        },
      },
      null,
      2,
    );
    copyText(id, snippet, "Client JSON copied");
  };

  const openCreateModal = (preset?: ProviderEndpointSummary) => {
    setEditing(null);
    setName(preset ? preset.name : "");
    setSlug(preset ? preset.slug : "");
    setSlugTouched(Boolean(preset));
    setDescription(preset ? preset.description : "");
    setReadonlyOnly(false);
    setProviderIds(preset ? [preset.slug] : []);
    setToolFilterMode(EndpointToolFilterMode.ALL);
    setToolList([]);
    setCustomDomainsText("");
    setToolSearch("");
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (ep: McpEndpointRecord) => {
    setEditing(ep);
    setName(ep.name);
    setSlug(ep.slug);
    setSlugTouched(true);
    setDescription(ep.description);
    setReadonlyOnly(ep.readonlyOnly);
    setProviderIds(ep.providerIds);
    setToolFilterMode(ep.toolFilterMode);
    setToolList(ep.toolList);
    setCustomDomainsText((ep.customDomains ?? []).join("\n"));
    setToolSearch("");
    setFormError(null);
    setModalOpen(true);
  };

  const toggleProvider = (id: string) => {
    setProviderIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleTool = (toolName: string) => {
    setToolList((prev) =>
      prev.includes(toolName)
        ? prev.filter((t) => t !== toolName)
        : [...prev, toolName],
    );
  };

  const candidateTools = useMemo(() => {
    const providerSet = providerIds.length > 0 ? new Set(providerIds) : null;
    return allTools.filter((t) => {
      if (providerSet && !providerSet.has(t.moduleId)) return false;
      if (readonlyOnly && !t.readonlyAvailable) return false;
      return true;
    });
  }, [allTools, providerIds, readonlyOnly]);

  const filteredCandidateTools = useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    if (!q) return candidateTools;
    return candidateTools.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.moduleId.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q),
    );
  }, [candidateTools, toolSearch]);

  const estimatedToolCount = useMemo(() => {
    if (toolFilterMode === EndpointToolFilterMode.ALL) {
      return candidateTools.length;
    }
    const set = new Set(toolList);
    if (toolFilterMode === EndpointToolFilterMode.ALLOWLIST) {
      return candidateTools.filter((t) => set.has(t.name)).length;
    }
    return candidateTools.filter((t) => !set.has(t.name)).length;
  }, [candidateTools, toolFilterMode, toolList]);

  const estimatedStatus = getToolCountTone(estimatedToolCount);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormError(null);

    try {
      const finalSlug = slug.trim() || slugify(name);
      const effectiveTools =
        toolFilterMode === EndpointToolFilterMode.ALL ? [] : toolList;
      const parsedDomains = customDomainsText
        .split(/[\n,]+/)
        .map((d) => d.trim())
        .filter(Boolean);

      if (editing) {
        await apiRequest(`/endpoints/${editing.id}`, {
          method: "PATCH",
          body: JSON.stringify({
            name: name.trim(),
            description: description.trim(),
            readonlyOnly,
            providerIds,
            toolFilterMode,
            toolList: effectiveTools,
            customDomains: parsedDomains,
          }),
        });
        toast.success("Endpoint updated", `/mcp/${editing.slug} saved.`);
      } else {
        await apiRequest("/endpoints", {
          method: "POST",
          body: JSON.stringify({
            slug: finalSlug,
            name: name.trim(),
            description: description.trim(),
            readonlyOnly,
            providerIds,
            toolFilterMode,
            toolList: effectiveTools,
            customDomains: parsedDomains,
          }),
        });
        toast.success("Endpoint created", `/mcp/${finalSlug} is now active.`);
      }

      setModalOpen(false);
      await loadData();
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to save endpoint";
      setFormError(msg);
      toast.error("Save failed", msg);
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (ep: McpEndpointRecord) => {
    await apiRequest(`/endpoints/${ep.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: !ep.enabled }),
    });
    toast.info(
      ep.enabled ? "Endpoint disabled" : "Endpoint enabled",
      `/mcp/${ep.slug} updated.`,
    );
    await loadData();
  };

  const handleConfirmDelete = async () => {
    if (!deletingTarget) return;
    setDeleting(true);
    try {
      await apiRequest(`/endpoints/${deletingTarget.id}`, { method: "DELETE" });
      toast.success(
        "Endpoint deleted",
        `/mcp/${deletingTarget.slug} has been removed.`,
      );
      setDeletingTarget(null);
      await loadData();
    } catch (err: unknown) {
      toast.error(
        "Delete failed",
        err instanceof Error ? err.message : "Failed to delete endpoint",
      );
    } finally {
      setDeleting(false);
    }
  };

  const activeCustomCount = endpoints.filter((e) => e.enabled).length;

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      <PageHeader
        title={
          <>
            <Route className="h-6 w-6 text-accent" />
            <span>Endpoints</span>
          </>
        }
        description="Custom MCP endpoints (/mcp/:slug), automatic provider endpoints, and global defaults."
        action={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={refreshing}
              onClick={() => void loadData(true)}
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5", refreshing && "animate-spin")}
              />
              <span>Refresh</span>
            </Button>
            {isAdmin && (
              <Button size="sm" onClick={() => openCreateModal()}>
                <Plus className="h-3.5 w-3.5" />
                <span>New Endpoint</span>
              </Button>
            )}
          </>
        }
      />

      {/* Summary Chips */}
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="accent">
          {endpoints.length} custom{" "}
          {endpoints.length === 1 ? "endpoint" : "endpoints"}
        </Badge>
        <Badge variant="success">{activeCustomCount} active</Badge>
        <Badge variant="info">
          {providerEndpoints.length} auto provider{" "}
          {providerEndpoints.length === 1 ? "endpoint" : "endpoints"}
        </Badge>
        <Badge variant="default">2 built-in defaults</Badge>
      </div>

      {/* Custom Endpoints */}
      <Section
        title={
          <>
            Custom Endpoints (<code className="font-mono">/mcp/:slug</code>)
          </>
        }
        description="Create custom endpoints (recommended: 10–25 tools) so each client only connects to the providers and tools it needs."
      >
        {loading && endpoints.length === 0 ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Skeleton className="h-52 rounded-2xl" />
            <Skeleton className="h-52 rounded-2xl" />
          </div>
        ) : endpoints.length === 0 ? (
          <EmptyState
            icon={<Route className="h-6 w-6" />}
            title="No custom endpoints yet"
            description="Create a custom endpoint like /mcp/docs or /mcp/ops to expose only the tools a client needs."
            actionLabel={isAdmin ? "Create First Endpoint" : undefined}
            onAction={isAdmin ? () => openCreateModal() : undefined}
          />
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {endpoints.map((ep) => {
              const countTone = getToolCountTone(ep.toolCount);
              return (
                <Card
                  key={ep.id}
                  className="flex flex-col justify-between gap-4"
                >
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-3">
                        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-subtle text-accent">
                          <Route className="h-5 w-5" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="truncate text-sm font-semibold text-content-primary">
                              {ep.name}
                            </h3>
                            <Badge variant={ep.enabled ? "success" : "default"}>
                              {ep.enabled ? "Active" : "Disabled"}
                            </Badge>
                          </div>
                          <code className="mt-0.5 block truncate font-mono text-[11px] text-content-muted">
                            /mcp/{ep.slug}
                          </code>
                        </div>
                      </div>

                      <Badge variant={ep.readonlyOnly ? "info" : "warning"}>
                        {ep.readonlyOnly ? "Read-Only" : "Full Access"}
                      </Badge>
                    </div>

                    {ep.description && (
                      <p className="text-xs leading-relaxed text-content-secondary">
                        {ep.description}
                      </p>
                    )}

                    {/* URL Copy Box */}
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2 rounded-xl border border-border-subtle bg-canvas px-3 py-2">
                        <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-content-primary">
                          {ep.url}
                        </code>
                        <button
                          type="button"
                          onClick={() =>
                            copyText(`url-${ep.id}`, ep.url, "Endpoint URL copied")
                          }
                          className="inline-flex shrink-0 items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                        >
                          {copiedId === `url-${ep.id}` ? (
                            <>
                              <Check className="h-3 w-3 text-success" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3 text-content-muted" />
                              Copy
                            </>
                          )}
                        </button>
                      </div>

                      {ep.customDomainUrls?.map((domainUrl) => (
                        <div
                          key={domainUrl}
                          className="flex items-center justify-between gap-2 rounded-xl border border-accent-border bg-accent-subtle/40 px-3 py-2"
                        >
                          <div className="flex min-w-0 flex-1 items-center gap-2">
                            <Globe className="h-3.5 w-3.5 shrink-0 text-accent" />
                            <code className="min-w-0 flex-1 truncate font-mono text-[11px] font-semibold text-content-primary">
                              {domainUrl}
                            </code>
                          </div>
                          <div className="flex shrink-0 items-center gap-1">
                            <button
                              type="button"
                              onClick={() =>
                                copyText(
                                  `cd-url-${ep.id}-${domainUrl}`,
                                  domainUrl,
                                  "Custom domain URL copied",
                                )
                              }
                              className="inline-flex items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                            >
                              {copiedId === `cd-url-${ep.id}-${domainUrl}` ? (
                                <>
                                  <Check className="h-3 w-3 text-success" />
                                  Copied
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3 text-content-muted" />
                                  Copy
                                </>
                              )}
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                copyClientJson(
                                  `cd-json-${ep.id}-${domainUrl}`,
                                  ep.slug,
                                  domainUrl,
                                )
                              }
                              className="inline-flex items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                            >
                              {copiedId === `cd-json-${ep.id}-${domainUrl}` ? (
                                <Check className="h-3 w-3 text-success" />
                              ) : (
                                <Copy className="h-3 w-3 text-content-muted" />
                              )}
                              JSON
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant={countTone.variant}>
                        {ep.toolCount > 30 && (
                          <AlertTriangle className="h-3 w-3" />
                        )}
                        <Wrench className="h-3 w-3" />
                        {ep.toolCount} tools · {countTone.label}
                      </Badge>
                      <Badge variant="default">
                        {ep.toolFilterMode === EndpointToolFilterMode.ALL
                          ? "All provider tools"
                          : ep.toolFilterMode ===
                              EndpointToolFilterMode.ALLOWLIST
                            ? `Allowlist (${ep.toolList.length})`
                            : `Denylist (${ep.toolList.length})`}
                      </Badge>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <Blocks className="h-3.5 w-3.5 text-content-muted" />
                      {ep.providerIds.length === 0 ? (
                        <Badge variant="default">All enabled providers</Badge>
                      ) : (
                        ep.providerIds.map((pid) => (
                          <Badge key={pid} variant="accent">
                            {pid}
                          </Badge>
                        ))
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-3">
                    <span className="text-[11px] text-content-muted">
                      Updated {formatRelativeTime(ep.updatedAt)}
                    </span>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() =>
                          copyClientJson(`json-${ep.id}`, ep.slug, ep.url)
                        }
                      >
                        {copiedId === `json-${ep.id}` ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-success" />
                            <span>Copied JSON</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            <span>Client JSON</span>
                          </>
                        )}
                      </Button>

                      {isAdmin && (
                        <>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => void handleToggleEnabled(ep)}
                          >
                            {ep.enabled ? "Disable" : "Enable"}
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={`Edit ${ep.name}`}
                            onClick={() => openEditModal(ep)}
                            className="h-8 w-8"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={`Delete ${ep.name}`}
                            onClick={() => setDeletingTarget(ep)}
                            className="h-8 w-8 text-content-muted hover:text-danger"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </Section>

      {/* Automatic Provider Endpoints */}
      {providerEndpoints.length > 0 && (
        <Section
          title="Automatic Provider Endpoints"
          description="Every active provider is automatically reachable at /mcp/<provider-slug> without manual setup. Click Customize to override with read-only mode or tool allowlists."
        >
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {providerEndpoints.map((pe) => {
              const countTone = getToolCountTone(pe.toolCount);
              return (
                <Card key={pe.slug} className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-subtle text-accent">
                        <Blocks className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <h3 className="truncate text-sm font-semibold text-content-primary">
                            {pe.name}
                          </h3>
                          <Badge variant="default">Auto</Badge>
                        </div>
                        <code className="font-mono text-[11px] text-content-muted">
                          /mcp/{pe.slug}
                        </code>
                      </div>
                    </div>
                    <Badge variant={countTone.variant}>{pe.toolCount} tools</Badge>
                  </div>

                  {pe.description && (
                    <p className="line-clamp-2 text-xs text-content-secondary">
                      {pe.description}
                    </p>
                  )}

                  <div className="flex items-center justify-between gap-2 rounded-xl border border-border-subtle bg-canvas px-3 py-2">
                    <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-content-primary">
                      {pe.url}
                    </code>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          copyText(
                            `p-url-${pe.slug}`,
                            pe.url,
                            "Provider URL copied",
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                      >
                        {copiedId === `p-url-${pe.slug}` ? (
                          <Check className="h-3 w-3 text-success" />
                        ) : (
                          <Copy className="h-3 w-3 text-content-muted" />
                        )}
                        URL
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          copyClientJson(`p-json-${pe.slug}`, pe.slug, pe.url)
                        }
                        className="inline-flex items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                      >
                        {copiedId === `p-json-${pe.slug}` ? (
                          <Check className="h-3 w-3 text-success" />
                        ) : (
                          <Copy className="h-3 w-3 text-content-muted" />
                        )}
                        JSON
                      </button>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => openCreateModal(pe)}
                          className="inline-flex items-center gap-1 rounded-full border border-accent-border bg-accent-subtle px-2.5 py-1 text-[11px] font-semibold text-accent hover:bg-accent hover:text-accent-foreground transition-colors cursor-pointer"
                        >
                          Customize
                        </button>
                      )}
                    </div>
                  </div>
                </Card>
              );
            })}
          </div>
        </Section>
      )}

      {/* Default Built-in Endpoints */}
      <Section
        title="Built-in Global Endpoints"
        description="Default endpoints available to all OAuth and API key clients."
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {builtins.map((b) => {
            const countTone = getToolCountTone(b.toolCount);
            return (
              <Card key={b.slug} className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-border-default bg-canvas text-content-secondary">
                      <Globe className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <h3 className="truncate text-sm font-semibold text-content-primary">
                        {b.name}
                      </h3>
                      <code className="font-mono text-[11px] text-content-muted">
                        /{b.slug}
                      </code>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge variant={b.readonlyOnly ? "info" : "warning"}>
                      {b.readonlyOnly ? "Read-Only" : "Full Access"}
                    </Badge>
                    <Badge variant={countTone.variant}>{b.toolCount} tools</Badge>
                  </div>
                </div>

                <p className="text-xs text-content-secondary">{b.description}</p>

                <div className="flex items-center justify-between gap-2 rounded-xl border border-border-subtle bg-canvas px-3 py-2">
                  <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-content-primary">
                    {b.url}
                  </code>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() =>
                        copyText(`b-url-${b.slug}`, b.url, "Endpoint URL copied")
                      }
                      className="inline-flex items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                    >
                      {copiedId === `b-url-${b.slug}` ? (
                        <Check className="h-3 w-3 text-success" />
                      ) : (
                        <Copy className="h-3 w-3 text-content-muted" />
                      )}
                      URL
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        copyClientJson(`b-json-${b.slug}`, b.slug, b.url)
                      }
                      className="inline-flex items-center gap-1 rounded-full border border-border-default bg-surface px-2.5 py-1 text-[11px] font-medium text-content-primary hover:bg-surface-hover cursor-pointer"
                    >
                      {copiedId === `b-json-${b.slug}` ? (
                        <Check className="h-3 w-3 text-success" />
                      ) : (
                        <Copy className="h-3 w-3 text-content-muted" />
                      )}
                      JSON
                    </button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      </Section>

      {/* Create / Edit Modal */}
      <Modal
        isOpen={modalOpen}
        maxWidth="2xl"
        title={
          editing
            ? `Edit Endpoint — /mcp/${editing.slug}`
            : "Create Custom Endpoint"
        }
        description="Expose selected providers and tools at /mcp/:slug with separate OAuth sessions."
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSave} className="space-y-5">
          {formError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Display Name"
              value={name}
              onChange={(e) => {
                const v = e.target.value;
                setName(v);
                if (!slugTouched && !editing) {
                  setSlug(slugify(v));
                }
              }}
              placeholder="e.g. Docs Search, Homelab Ops"
              required
            />

            <Input
              label="Endpoint Slug"
              value={slug}
              disabled={Boolean(editing)}
              onChange={(e) => {
                setSlugTouched(true);
                setSlug(slugify(e.target.value));
              }}
              placeholder="e.g. docs, ops, monitor"
              className="font-mono"
              helperText={`${baseOrigin}/mcp/${slug || "<slug>"}`}
              required
            />
          </div>

          <Textarea
            label="Description (optional)"
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Tools for documentation search and troubleshooting"
          />

          <Textarea
            label="Custom Domains (optional, one hostname per line)"
            rows={2}
            className="font-mono text-xs"
            value={customDomainsText}
            onChange={(e) => setCustomDomainsText(e.target.value)}
            placeholder={"ops-mcp.example.com\ndocs-mcp.example.com"}
            helperText="Point these hostnames to PrivateMCP in your reverse proxy. Each custom domain gets its own OAuth issuer and hides the Admin Dashboard."
          />

          <label className="flex items-center justify-between gap-3 rounded-2xl border border-border-default bg-canvas px-4 py-3 text-xs cursor-pointer">
            <div>
              <div className="font-semibold text-content-primary">
                Enforce Read-Only Mode
              </div>
              <div className="mt-0.5 text-[11px] text-content-muted">
                Restricts this endpoint to read-only tools and mcp:read scope
                only.
              </div>
            </div>
            <input
              type="checkbox"
              checked={readonlyOnly}
              onChange={(e) => setReadonlyOnly(e.target.checked)}
              className="h-4 w-4 accent-accent"
            />
          </label>

          {/* Provider Selection */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                Included Providers (
                {providerIds.length === 0
                  ? "All"
                  : `${providerIds.length}/${modules.length}`}
                )
              </span>
              {providerIds.length > 0 && (
                <button
                  type="button"
                  onClick={() => setProviderIds([])}
                  className="text-xs font-medium text-accent hover:underline cursor-pointer"
                >
                  Include all
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {modules.map((mod) => {
                const checked = providerIds.includes(mod.id);
                return (
                  <button
                    key={mod.id}
                    type="button"
                    onClick={() => toggleProvider(mod.id)}
                    className={cn(
                      "flex items-start gap-2.5 rounded-2xl border px-3.5 py-2.5 text-left transition-colors cursor-pointer",
                      checked
                        ? "border-accent bg-accent-subtle"
                        : "border-border-default bg-surface hover:border-border-hover",
                    )}
                  >
                    {checked ? (
                      <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                    ) : (
                      <Square className="mt-0.5 h-4 w-4 shrink-0 text-content-muted" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-xs font-semibold text-content-primary">
                          {mod.name}
                        </span>
                        <Badge variant="default">
                          {readonlyOnly ? mod.readonlyToolCount : mod.toolCount}{" "}
                          tools
                        </Badge>
                      </div>
                      <code className="font-mono text-[10px] text-content-muted">
                        {mod.id}
                      </code>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Tool Filter Mode */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-content-muted">
                Tool Filter Policy
              </span>
              <Badge variant={estimatedStatus.variant}>
                {estimatedToolCount > 30 && (
                  <AlertTriangle className="h-3 w-3" />
                )}
                Estimated: {estimatedToolCount} tools · {estimatedStatus.label}
              </Badge>
            </div>

            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  {
                    id: EndpointToolFilterMode.ALL,
                    label: "All Tools",
                    desc: "Expose every tool from selected providers",
                  },
                  {
                    id: EndpointToolFilterMode.ALLOWLIST,
                    label: "Allowlist",
                    desc: "Expose ONLY checked tools",
                  },
                  {
                    id: EndpointToolFilterMode.DENYLIST,
                    label: "Denylist",
                    desc: "Hide checked tools",
                  },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setToolFilterMode(opt.id)}
                  className={cn(
                    "rounded-2xl border px-3 py-2.5 text-left transition-colors cursor-pointer",
                    toolFilterMode === opt.id
                      ? "border-accent bg-accent-subtle"
                      : "border-border-default bg-surface hover:border-border-hover",
                  )}
                >
                  <div className="text-xs font-semibold text-content-primary">
                    {opt.label}
                  </div>
                  <div className="mt-0.5 text-[10px] text-content-muted">
                    {opt.desc}
                  </div>
                </button>
              ))}
            </div>

            {toolFilterMode !== EndpointToolFilterMode.ALL && (
              <div className="space-y-2 rounded-2xl border border-border-default bg-canvas p-3">
                <SearchInput
                  value={toolSearch}
                  onChange={setToolSearch}
                  placeholder="Filter tools..."
                />

                <div className="max-h-48 space-y-1 overflow-y-auto pr-1">
                  {filteredCandidateTools.length === 0 ? (
                    <div className="py-4 text-center text-xs text-content-muted">
                      No matching tools available for current provider /
                      read-only selection.
                    </div>
                  ) : (
                    filteredCandidateTools.map((tool) => {
                      const checked = toolList.includes(tool.name);
                      return (
                        <button
                          key={`${tool.moduleId}:${tool.name}`}
                          type="button"
                          onClick={() => toggleTool(tool.name)}
                          className="flex w-full items-center justify-between gap-2 rounded-xl border border-border-subtle bg-surface px-3 py-2 text-left text-xs hover:border-border-hover cursor-pointer"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            {checked ? (
                              <CheckSquare className="h-3.5 w-3.5 shrink-0 text-accent" />
                            ) : (
                              <Square className="h-3.5 w-3.5 shrink-0 text-content-muted" />
                            )}
                            <code className="truncate font-mono font-medium text-content-primary">
                              {tool.name}
                            </code>
                          </div>
                          <Badge variant="default">{tool.moduleId}</Badge>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2 border-t border-border-subtle pt-4">
            <Button
              type="button"
              variant="ghost"
              onClick={() => setModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" isLoading={saving}>
              {editing ? "Save Changes" : "Create Endpoint"}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        isOpen={Boolean(deletingTarget)}
        onClose={() => setDeletingTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete Endpoint"
        description={`Delete endpoint "/mcp/${deletingTarget?.slug ?? ""}"? Connected clients pointing to this URL will immediately stop working.`}
        confirmLabel="Delete Endpoint"
        isDestructive
        isLoading={deleting}
      />
    </div>
  );
}
