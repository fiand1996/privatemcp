import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  ArrowLeftRight,
  Blocks,
  Box,
  Check,
  ChevronDown,
  ChevronRight,
  Cog,
  Copy,
  FileCode2,
  FilePenLine,
  FileSearch,
  FolderInput,
  FolderSearch,
  FolderTree,
  History,
  Info,
  Layers,
  LayoutGrid,
  ListChecks,
  Lock,
  Play,
  Server,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  Wrench,
} from "lucide-react";
import {
  UserRole,
  type DashboardSummary,
  type McpModuleDescriptor,
  type McpToolDescriptor,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useAuth } from "../../context/AuthContext";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { SearchInput } from "../../common/components/ui/SearchInput";
import { PageHeader } from "../../common/components/ui/Section";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn } from "../../common/lib/utils";
import {
  ToolPlaygroundModal,
  type PlaygroundToolTarget,
} from "./ToolPlaygroundModal";

type FilterMode = "all" | "readonly" | "mutating";

function getToolIcon(name: string) {
  switch (name) {
    case "list_servers":
      return Server;
    case "system_info":
      return Info;
    case "list_dir":
      return FolderTree;
    case "find_files":
      return FolderSearch;
    case "search_files":
      return FileSearch;
    case "edit_file":
      return FilePenLine;
    case "read_file":
    case "write_file":
      return FileCode2;
    case "exec_command":
      return Terminal;
    case "exec_async":
      return Play;
    case "get_job_status":
      return ListChecks;
    case "cancel_job":
      return Square;
    case "systemd_manage":
      return Cog;
    case "docker_manage":
      return Box;
    case "docker_compose":
      return Layers;
    case "delete_file":
      return Trash2;
    case "move_file":
      return FolderInput;
    case "rollback_file":
      return History;
    case "transfer_file":
      return ArrowLeftRight;
    default:
      return Wrench;
  }
}

export function ToolsView() {
  const [searchParams] = useSearchParams();
  const { user } = useAuth();
  const toast = useToast();
  const canTest =
    user?.role === UserRole.ADMIN || user?.role === UserRole.OPERATOR;
  const [modules, setModules] = useState<McpModuleDescriptor[]>([]);
  const [tools, setTools] = useState<McpToolDescriptor[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<FilterMode>("all");
  const [selectedModule, setSelectedModule] = useState<string>(
    () => searchParams.get("module") || "all",
  );
  const [search, setSearch] = useState("");
  const [expandedTool, setExpandedTool] = useState<string | null>(null);
  const [copiedTool, setCopiedTool] = useState<string | null>(null);
  const [testingTool, setTestingTool] = useState<PlaygroundToolTarget | null>(
    null,
  );

  useEffect(() => {
    apiRequest<DashboardSummary>("/dashboard/summary")
      .then((res) => {
        setModules(res.modules ?? []);
        setTools(res.tools);
      })
      .finally(() => setLoading(false));
  }, []);

  const moduleScopedTools = useMemo(
    () =>
      selectedModule === "all"
        ? tools
        : tools.filter((t) => t.moduleId === selectedModule),
    [tools, selectedModule],
  );

  const counts = useMemo(() => {
    const readonly = moduleScopedTools.filter(
      (t) => t.readonlyAvailable,
    ).length;
    return {
      all: moduleScopedTools.length,
      readonly,
      mutating: moduleScopedTools.length - readonly,
    };
  }, [moduleScopedTools]);

  const filteredTools = useMemo(() => {
    const q = search.trim().toLowerCase();
    return moduleScopedTools.filter((tool) => {
      if (filter === "readonly" && !tool.readonlyAvailable) return false;
      if (filter === "mutating" && tool.readonlyAvailable) return false;
      if (!q) return true;
      return (
        tool.name.toLowerCase().includes(q) ||
        tool.title.toLowerCase().includes(q) ||
        tool.moduleName.toLowerCase().includes(q) ||
        tool.description.toLowerCase().includes(q) ||
        tool.requiredScope.toLowerCase().includes(q) ||
        tool.parameters.some((p) => p.name.toLowerCase().includes(q))
      );
    });
  }, [moduleScopedTools, filter, search]);

  const copyExample = (tool: McpToolDescriptor) => {
    const snippet = JSON.stringify(
      { name: tool.name, arguments: tool.exampleArgs },
      null,
      2,
    );
    void navigator.clipboard.writeText(snippet);
    setCopiedTool(tool.name);
    toast.success("Copied example call", `${tool.name} JSON copied.`);
    window.setTimeout(() => setCopiedTool(null), 1500);
  };

  const openPlayground = (tool: McpToolDescriptor) => {
    setTestingTool({
      moduleId: tool.moduleId,
      moduleName: tool.moduleName,
      toolName: tool.name,
      title: tool.title,
      description: tool.description,
      requiredScope: tool.requiredScope,
      readonlyAvailable: tool.readonlyAvailable,
      risk: tool.risk,
      parameters: tool.parameters,
      exampleArgs: tool.exampleArgs,
    });
  };

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      <PageHeader
        title={
          <>
            <LayoutGrid className="h-6 w-6 text-accent" />
            <span>MCP Tools</span>
          </>
        }
        description="Browse available MCP tools with their parameters and required scopes."
      />

      {/* Registered Modules Strip */}
      {modules.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setSelectedModule("all")}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
              selectedModule === "all"
                ? "border-accent bg-accent-subtle text-accent font-semibold"
                : "border-border-default bg-surface text-content-secondary hover:border-border-hover hover:text-content-primary",
            )}
          >
            <Blocks className="h-3.5 w-3.5" />
            <span>All Modules ({modules.length})</span>
          </button>
          {modules.map((mod) => (
            <button
              key={mod.id}
              type="button"
              onClick={() => setSelectedModule(mod.id)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
                selectedModule === mod.id
                  ? "border-accent bg-accent-subtle text-accent font-semibold"
                  : "border-border-default bg-surface text-content-secondary hover:border-border-hover hover:text-content-primary",
              )}
            >
              <span>{mod.name}</span>
              <Badge variant="default">{mod.toolCount}</Badge>
            </button>
          ))}
        </div>
      )}

      {/* Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 rounded-xl border border-border-default bg-surface p-1">
          {(
            [
              { id: "all", label: `All (${counts.all})` },
              { id: "readonly", label: `Read-Only (${counts.readonly})` },
              { id: "mutating", label: `Write & Exec (${counts.mutating})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={cn(
                "rounded-lg px-3 py-1.5 text-xs font-medium transition-all cursor-pointer border",
                filter === tab.id
                  ? "bg-surface-hover text-content-primary border-border-default font-semibold"
                  : "text-content-secondary hover:text-content-primary border-transparent",
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Filter tools, scopes, or parameters..."
          wrapperClassName="w-full sm:w-72"
        />
      </div>

      {/* Tool List */}
      {loading && tools.length === 0 ? (
        <div className="space-y-2.5">
          <Skeleton className="h-16 w-full rounded-2xl" />
          <Skeleton className="h-16 w-full rounded-2xl" />
          <Skeleton className="h-16 w-full rounded-2xl" />
          <Skeleton className="h-16 w-full rounded-2xl" />
        </div>
      ) : filteredTools.length === 0 ? (
        <EmptyState
          icon={<Wrench className="h-6 w-6" />}
          title="No matching tools"
          description="Try clearing your search query or switching the permission filter."
        />
      ) : (
        <Card className="overflow-hidden p-0">
          <div className="divide-y divide-border-subtle">
            {filteredTools.map((tool) => {
              const toolKey = `${tool.moduleId}:${tool.name}`;
              const Icon = getToolIcon(tool.name);
              const isExpanded = expandedTool === toolKey;
              const riskVariant =
                tool.risk === "high"
                  ? "danger"
                  : tool.risk === "medium"
                    ? "warning"
                    : "success";

              return (
                <div key={toolKey}>
                  <div className="flex w-full flex-wrap items-center justify-between gap-3 px-5 py-4 transition-colors hover:bg-surface-hover">
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedTool(isExpanded ? null : toolKey)
                      }
                      className="flex min-w-0 flex-1 items-start gap-3 text-left cursor-pointer"
                    >
                      <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-border-subtle bg-canvas text-accent">
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="font-mono text-sm font-semibold text-content-primary">
                            {tool.name}
                          </code>
                          <span className="text-xs text-content-muted">
                            {tool.title}
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs leading-relaxed text-content-secondary">
                          {tool.description}
                        </p>
                      </div>
                    </button>

                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <Badge variant="default">
                        <Blocks className="h-3 w-3" />
                        {tool.moduleId}
                      </Badge>
                      <Badge variant="accent">
                        <Lock className="h-3 w-3" />
                        {tool.requiredScope}
                      </Badge>
                      <Badge
                        variant={tool.readonlyAvailable ? "info" : "warning"}
                      >
                        {tool.readonlyAvailable ? "Read-Only OK" : "/mcp only"}
                      </Badge>
                      <Badge variant={riskVariant}>
                        {tool.risk === "high" && (
                          <ShieldAlert className="h-3 w-3" />
                        )}
                        {tool.risk}
                      </Badge>
                      {canTest && (
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => openPlayground(tool)}
                          className="ml-1"
                        >
                          <Play className="h-3 w-3" />
                          <span>Test</span>
                        </Button>
                      )}
                      <button
                        type="button"
                        aria-label={
                          isExpanded
                            ? `Collapse ${tool.name}`
                            : `Expand ${tool.name}`
                        }
                        onClick={() =>
                          setExpandedTool(isExpanded ? null : toolKey)
                        }
                        className="ml-0.5 rounded-lg p-1 text-content-muted transition-colors hover:bg-muted hover:text-content-primary cursor-pointer"
                      >
                        {isExpanded ? (
                          <ChevronDown className="h-4 w-4" />
                        ) : (
                          <ChevronRight className="h-4 w-4" />
                        )}
                      </button>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="grid grid-cols-1 gap-4 border-t border-border-subtle bg-canvas/70 px-5 py-4 lg:grid-cols-5">
                      <div className="space-y-2 lg:col-span-3">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                          Parameters ({tool.parameters.length})
                        </div>
                        {tool.parameters.length === 0 ? (
                          <div className="rounded-xl border border-border-subtle bg-surface px-3.5 py-2.5 text-xs text-content-muted">
                            No input parameters required.
                          </div>
                        ) : (
                          <div className="divide-y divide-border-subtle rounded-xl border border-border-subtle bg-surface">
                            {tool.parameters.map((param) => (
                              <div
                                key={param.name}
                                className="px-3.5 py-2.5 text-xs"
                              >
                                <div className="flex flex-wrap items-center gap-2">
                                  <code className="font-mono font-semibold text-content-primary">
                                    {param.name}
                                  </code>
                                  <span className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-[10px] text-content-secondary">
                                    {param.type}
                                  </span>
                                  <Badge
                                    variant={
                                      param.required ? "warning" : "default"
                                    }
                                  >
                                    {param.required ? "required" : "optional"}
                                  </Badge>
                                  {param.defaultValue !== undefined && (
                                    <span className="font-mono text-[10px] text-content-muted">
                                      default: {param.defaultValue}
                                    </span>
                                  )}
                                </div>
                                <p className="mt-1 text-[11px] text-content-muted">
                                  {param.description}
                                </p>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="space-y-2 lg:col-span-2">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                            Example Call
                          </span>
                          <div className="flex items-center gap-1">
                            {canTest && (
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => openPlayground(tool)}
                              >
                                <Play className="h-3.5 w-3.5" />
                                <span>Test Tool</span>
                              </Button>
                            )}
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => copyExample(tool)}
                            >
                              {copiedTool === tool.name ? (
                                <>
                                  <Check className="h-3.5 w-3.5 text-success" />
                                  <span>Copied</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3.5 w-3.5" />
                                  <span>Copy JSON</span>
                                </>
                              )}
                            </Button>
                          </div>
                        </div>
                        <pre className="overflow-x-auto rounded-xl border border-border-subtle bg-surface p-3.5 font-mono text-[11px] leading-relaxed text-content-secondary">
                          {JSON.stringify(
                            { name: tool.name, arguments: tool.exampleArgs },
                            null,
                            2,
                          )}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </Card>
      )}

      <ToolPlaygroundModal
        tool={testingTool}
        onClose={() => setTestingTool(null)}
      />
    </div>
  );
}
