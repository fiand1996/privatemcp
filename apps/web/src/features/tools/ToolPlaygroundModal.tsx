import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Code2,
  Copy,
  FormInput,
  Lock,
  Play,
  RotateCcw,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import type {
  McpScope,
  McpToolParameter,
  McpToolRisk,
  ServerRecord,
  TestToolResult,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Modal } from "../../common/components/ui/Modal";
import { cn } from "../../common/lib/utils";

export interface PlaygroundToolTarget {
  moduleId: string;
  moduleName: string;
  toolName: string;
  title: string;
  description: string;
  requiredScope: McpScope;
  readonlyAvailable: boolean;
  risk?: McpToolRisk;
  parameters: McpToolParameter[];
  exampleArgs?: Record<string, unknown>;
}

interface ToolPlaygroundModalProps {
  tool: PlaygroundToolTarget | null;
  onClose: () => void;
}

type EditorMode = "form" | "json";

function parseQuotedEnumOptions(paramType: string): string[] | null {
  const parts = paramType
    .split("|")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length < 2) return null;
  const values: string[] = [];
  for (const part of parts) {
    if (part.startsWith('"') && part.endsWith('"') && part.length >= 2) {
      values.push(part.slice(1, -1));
    } else {
      return null;
    }
  }
  return values;
}

function isNumericParamType(paramType: string): boolean {
  return paramType === "number" || paramType === "integer";
}

function isComplexParamType(paramType: string): boolean {
  return (
    paramType === "object" ||
    paramType === "array" ||
    paramType.endsWith("[]") ||
    paramType === "unknown"
  );
}

function parseDefaultValue(param: McpToolParameter): unknown {
  if (param.defaultValue === undefined) return undefined;
  const raw = param.defaultValue;
  if (param.type === "boolean") {
    return raw === "true";
  }
  if (isNumericParamType(param.type)) {
    const num = Number(raw);
    return Number.isFinite(num) ? num : undefined;
  }
  if (isComplexParamType(param.type)) {
    try {
      return JSON.parse(raw);
    } catch {
      return raw;
    }
  }
  return raw;
}

function isServerIdParam(name: string): boolean {
  return (
    name === "server_id" ||
    name === "source_server_id" ||
    name === "target_server_id"
  );
}

function buildInitialArgs(
  tool: PlaygroundToolTarget,
  servers: ServerRecord[],
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...(tool.exampleArgs ?? {}) };
  const enabledServerIds = servers.filter((s) => s.enabled).map((s) => s.id);
  const firstServerId = enabledServerIds[0];

  for (const param of tool.parameters) {
    if (
      tool.moduleId === "server-ops" &&
      isServerIdParam(param.name) &&
      firstServerId
    ) {
      const existing = out[param.name];
      if (
        typeof existing !== "string" ||
        !enabledServerIds.includes(existing)
      ) {
        out[param.name] = firstServerId;
      }
      continue;
    }

    if (out[param.name] !== undefined) continue;

    if (param.defaultValue !== undefined) {
      out[param.name] = parseDefaultValue(param);
      continue;
    }

    if (param.required) {
      const enumOpts = parseQuotedEnumOptions(param.type);
      if (enumOpts && enumOpts.length > 0) {
        out[param.name] = enumOpts[0];
      } else if (param.type === "boolean") {
        out[param.name] = false;
      } else if (isNumericParamType(param.type)) {
        out[param.name] = 0;
      } else if (param.type === "array" || param.type.endsWith("[]")) {
        out[param.name] = [];
      } else if (param.type === "object") {
        out[param.name] = {};
      } else {
        out[param.name] = "";
      }
    }
  }

  return out;
}

function argsToFormValues(
  args: Record<string, unknown>,
  parameters: McpToolParameter[],
): Record<string, string | boolean> {
  const map: Record<string, string | boolean> = {};
  for (const param of parameters) {
    const val = args[param.name];
    if (param.type === "boolean") {
      map[param.name] = Boolean(val);
    } else if (val === undefined || val === null) {
      map[param.name] = "";
    } else if (typeof val === "object") {
      map[param.name] = JSON.stringify(val, null, 2);
    } else {
      map[param.name] = String(val);
    }
  }
  return map;
}

function formValuesToArgs(
  formValues: Record<string, string | boolean>,
  parameters: McpToolParameter[],
  baseExtras: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const paramNames = new Set(parameters.map((p) => p.name));

  // Preserve any extra keys that were present in raw JSON mode
  for (const [k, v] of Object.entries(baseExtras)) {
    if (!paramNames.has(k)) {
      out[k] = v;
    }
  }

  for (const param of parameters) {
    const raw = formValues[param.name];
    if (param.type === "boolean") {
      if (raw === true || param.required || param.defaultValue === "true") {
        out[param.name] = Boolean(raw);
      }
      continue;
    }

    const str = typeof raw === "string" ? raw : "";
    if (str.trim() === "") {
      if (param.required) {
        if (isNumericParamType(param.type)) {
          throw new Error(
            param.type === "integer"
              ? `Parameter '${param.name}' requires a valid integer`
              : `Parameter '${param.name}' requires a valid number`,
          );
        }
        if (isComplexParamType(param.type)) {
          throw new Error(`Parameter '${param.name}' requires valid JSON`);
        }
        out[param.name] = str;
      }
      continue;
    }

    if (isNumericParamType(param.type)) {
      const parsedNum = Number(str);
      if (!Number.isFinite(parsedNum)) {
        throw new Error(`Parameter '${param.name}' must be a valid number`);
      }
      if (param.type === "integer" && !Number.isInteger(parsedNum)) {
        throw new Error(`Parameter '${param.name}' must be a whole integer`);
      }
      out[param.name] = parsedNum;
      continue;
    }

    if (isComplexParamType(param.type)) {
      try {
        out[param.name] = JSON.parse(str);
      } catch {
        // Allow plain strings for union/unknown types unless strict array/object
        if (param.type === "object" || param.type === "array" || param.type.endsWith("[]")) {
          throw new Error(`Parameter '${param.name}' must be valid JSON`);
        }
        out[param.name] = str;
      }
      continue;
    }

    out[param.name] = str;
  }

  return out;
}

function formatBlockText(text: string): string {
  const trimmed = text.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return text;
    }
  }
  return text;
}

export function ToolPlaygroundModal({
  tool,
  onClose,
}: ToolPlaygroundModalProps) {
  const toast = useToast();
  const [servers, setServers] = useState<ServerRecord[]>([]);
  const serversRef = useRef<ServerRecord[]>(servers);
  serversRef.current = servers;
  const [editorMode, setEditorMode] = useState<EditorMode>("form");
  const [formValues, setFormValues] = useState<
    Record<string, string | boolean>
  >({});
  const [extraJsonArgs, setExtraJsonArgs] = useState<Record<string, unknown>>(
    {},
  );
  const [rawJson, setRawJson] = useState("{}");
  const [readonlyMode, setReadonlyMode] = useState(false);
  const [running, setRunning] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<TestToolResult | null>(null);
  const [copiedOutput, setCopiedOutput] = useState(false);

  const needsServers = useMemo(
    () =>
      Boolean(
        tool &&
          tool.moduleId === "server-ops" &&
          tool.parameters.some((p) => isServerIdParam(p.name)),
      ),
    [tool],
  );

  useEffect(() => {
    if (!needsServers) return;
    let active = true;
    apiRequest<{ items: ServerRecord[] }>("/servers")
      .then((res) => {
        if (active) setServers(res.items ?? []);
      })
      .catch(() => {
        // ignore if server list unavailable
      });
    return () => {
      active = false;
    };
  }, [needsServers]);

  useEffect(() => {
    if (!tool) return;
    const initial = buildInitialArgs(tool, serversRef.current);
    setFormValues(argsToFormValues(initial, tool.parameters));
    setExtraJsonArgs({});
    setRawJson(JSON.stringify(initial, null, 2));
    setEditorMode(tool.parameters.length > 0 ? "form" : "json");
    setReadonlyMode(false);
    setErrorMsg(null);
    setResult(null);
    setCopiedOutput(false);
  }, [tool]);

  useEffect(() => {
    if (!tool || tool.moduleId !== "server-ops" || servers.length === 0) return;
    const enabledServerIds = servers.filter((s) => s.enabled).map((s) => s.id);
    const firstServerId = enabledServerIds[0];
    if (!firstServerId) return;

    const serverParams = tool.parameters.filter((p) => isServerIdParam(p.name));
    if (serverParams.length === 0) return;

    setFormValues((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const param of serverParams) {
        const cur = prev[param.name];
        if (typeof cur !== "string" || !enabledServerIds.includes(cur)) {
          next[param.name] = firstServerId;
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [servers, tool]);

  if (!tool) return null;

  const switchEditorMode = (nextMode: EditorMode) => {
    if (nextMode === editorMode) return;
    setErrorMsg(null);
    if (nextMode === "json") {
      try {
        const args = formValuesToArgs(
          formValues,
          tool.parameters,
          extraJsonArgs,
        );
        setRawJson(JSON.stringify(args, null, 2));
        setEditorMode("json");
      } catch (err: unknown) {
        setErrorMsg(
          err instanceof Error ? err.message : "Invalid parameter values",
        );
      }
      return;
    }

    try {
      const parsed = JSON.parse(rawJson || "{}") as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Arguments JSON must be an object");
      }
      const obj = parsed as Record<string, unknown>;
      setFormValues(argsToFormValues(obj, tool.parameters));
      setExtraJsonArgs(obj);
      setEditorMode("form");
    } catch (err: unknown) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : "Arguments must be a valid JSON object",
      );
    }
  };

  const handleReset = () => {
    const initial = buildInitialArgs(tool, servers);
    setFormValues(argsToFormValues(initial, tool.parameters));
    setExtraJsonArgs({});
    setRawJson(JSON.stringify(initial, null, 2));
    setErrorMsg(null);
    setResult(null);
  };

  const handleRun = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setRunning(true);

    try {
      let args: Record<string, unknown>;
      if (editorMode === "json") {
        let parsed: unknown;
        try {
          parsed = JSON.parse(rawJson || "{}");
        } catch {
          throw new Error("Arguments must be valid JSON");
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Arguments JSON must be an object");
        }
        args = parsed as Record<string, unknown>;
      } else {
        args = formValuesToArgs(formValues, tool.parameters, extraJsonArgs);
      }

      const res = await apiRequest<TestToolResult>("/tools/test", {
        method: "POST",
        body: JSON.stringify({
          moduleId: tool.moduleId,
          toolName: tool.toolName,
          arguments: args,
          readonly: readonlyMode,
        }),
      });
      setResult(res);
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Tool execution request failed";
      setErrorMsg(msg);
      setResult(null);
    } finally {
      setRunning(false);
    }
  };

  const handleCopyOutput = () => {
    if (!result) return;
    const text = result.content
      .map((block) =>
        block.type === "text" && typeof block.text === "string"
          ? block.text
          : JSON.stringify(block, null, 2),
      )
      .join("\n");
    void navigator.clipboard.writeText(
      text || JSON.stringify(result.structuredContent ?? result, null, 2),
    );
    setCopiedOutput(true);
    toast.success("Output copied", `${tool.toolName} result copied.`);
    window.setTimeout(() => setCopiedOutput(false), 1500);
  };

  const enabledServers = servers.filter((s) => s.enabled);

  return (
    <Modal
      isOpen={Boolean(tool)}
      onClose={onClose}
      maxWidth="2xl"
      title={`Test Tool — ${tool.toolName}`}
      description={tool.description || tool.title}
    >
      <form onSubmit={handleRun} className="space-y-4">
        {/* Metadata Badges */}
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="default">{tool.moduleId}</Badge>
          <Badge variant="accent">
            <Lock className="h-3 w-3" />
            {tool.requiredScope}
          </Badge>
          <Badge variant={tool.readonlyAvailable ? "info" : "warning"}>
            {tool.readonlyAvailable ? "Read-Only OK" : "/mcp only"}
          </Badge>
          {tool.risk === "high" && (
            <Badge variant="danger">
              <ShieldAlert className="h-3 w-3" />
              high risk
            </Badge>
          )}
        </div>

        {/* High-risk live execution notice */}
        {tool.risk === "high" && (
          <div className="flex items-start gap-2.5 rounded-xl border border-warning-border bg-warning-subtle px-3.5 py-2.5 text-xs text-warning">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              This tool performs mutating or destructive actions. Executions run
              live through server guardrails and are recorded in Audit Logs.
            </span>
          </div>
        )}

        {/* Editor Mode Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center rounded-xl border border-border-default bg-canvas p-0.5 text-xs">
            <button
              type="button"
              disabled={tool.parameters.length === 0}
              onClick={() => switchEditorMode("form")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed",
                editorMode === "form"
                  ? "bg-surface text-content-primary"
                  : "text-content-muted hover:text-content-secondary",
              )}
            >
              <FormInput className="h-3.5 w-3.5" />
              <span>Form</span>
            </button>
            <button
              type="button"
              onClick={() => switchEditorMode("json")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium transition-colors cursor-pointer",
                editorMode === "json"
                  ? "bg-surface text-content-primary"
                  : "text-content-muted hover:text-content-secondary",
              )}
            >
              <Code2 className="h-3.5 w-3.5" />
              <span>Raw JSON</span>
            </button>
          </div>

          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={handleReset}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset Example</span>
          </Button>
        </div>

        {/* Arguments Editor */}
        {editorMode === "form" && tool.parameters.length > 0 ? (
          <div className="space-y-3 rounded-2xl border border-border-subtle bg-canvas p-4">
            {tool.parameters.map((param) => {
              const enumOpts = parseQuotedEnumOptions(param.type);
              const val = formValues[param.name];
              const strVal = typeof val === "string" ? val : "";
              const useServerSelect =
                tool.moduleId === "server-ops" &&
                isServerIdParam(param.name) &&
                enabledServers.length > 0;

              return (
                <div key={param.name} className="space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor={`pg-param-${param.name}`}
                      className="flex items-center gap-1.5 text-xs font-medium text-content-primary"
                    >
                      <code className="font-mono">{param.name}</code>
                      <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-content-muted">
                        {param.type}
                      </span>
                      {param.required && (
                        <span className="text-[10px] font-semibold text-warning">
                          required
                        </span>
                      )}
                    </label>
                    {param.defaultValue !== undefined && (
                      <span className="font-mono text-[10px] text-content-muted">
                        default: {param.defaultValue}
                      </span>
                    )}
                  </div>

                  {param.type === "boolean" ? (
                    <label className="inline-flex items-center gap-2 text-xs text-content-secondary cursor-pointer">
                      <input
                        id={`pg-param-${param.name}`}
                        name={param.name}
                        type="checkbox"
                        checked={Boolean(val)}
                        onChange={(e) =>
                          setFormValues((prev) => ({
                            ...prev,
                            [param.name]: e.target.checked,
                          }))
                        }
                        className="rounded border-border-default accent-accent"
                      />
                      <span>{param.description || "Enable option"}</span>
                    </label>
                  ) : useServerSelect ? (
                    <select
                      id={`pg-param-${param.name}`}
                      name={param.name}
                      value={strVal}
                      onChange={(e) =>
                        setFormValues((prev) => ({
                          ...prev,
                          [param.name]: e.target.value,
                        }))
                      }
                      className="w-full rounded-xl border border-border-default bg-surface px-3 py-2 text-xs text-content-primary outline-none focus:border-accent"
                    >
                      {enabledServers.map((srv) => (
                        <option key={srv.id} value={srv.id}>
                          {srv.name} ({srv.id})
                        </option>
                      ))}
                    </select>
                  ) : enumOpts ? (
                    <select
                      id={`pg-param-${param.name}`}
                      name={param.name}
                      value={strVal}
                      onChange={(e) =>
                        setFormValues((prev) => ({
                          ...prev,
                          [param.name]: e.target.value,
                        }))
                      }
                      className="w-full rounded-xl border border-border-default bg-surface px-3 py-2 text-xs text-content-primary outline-none focus:border-accent"
                    >
                      {!param.required && <option value="">(unset)</option>}
                      {enumOpts.map((opt) => (
                        <option key={opt} value={opt}>
                          {opt}
                        </option>
                      ))}
                    </select>
                  ) : isComplexParamType(param.type) ? (
                    <textarea
                      id={`pg-param-${param.name}`}
                      name={param.name}
                      rows={3}
                      value={strVal}
                      onChange={(e) =>
                        setFormValues((prev) => ({
                          ...prev,
                          [param.name]: e.target.value,
                        }))
                      }
                      placeholder={
                        param.type === "array" || param.type.endsWith("[]")
                          ? '["value"]'
                          : '{"key": "value"}'
                      }
                      className="w-full rounded-xl border border-border-default bg-surface px-3 py-2 font-mono text-xs text-content-primary outline-none focus:border-accent"
                    />
                  ) : (
                    <input
                      id={`pg-param-${param.name}`}
                      name={param.name}
                      type={isNumericParamType(param.type) ? "number" : "text"}
                      step={
                        param.type === "integer"
                          ? 1
                          : param.type === "number"
                            ? "any"
                            : undefined
                      }
                      value={strVal}
                      onChange={(e) =>
                        setFormValues((prev) => ({
                          ...prev,
                          [param.name]: e.target.value,
                        }))
                      }
                      placeholder={param.description || param.name}
                      className="w-full rounded-xl border border-border-default bg-surface px-3 py-2 font-mono text-xs text-content-primary outline-none focus:border-accent"
                    />
                  )}

                  {param.type !== "boolean" && param.description && (
                    <p className="text-[11px] text-content-muted">
                      {param.description}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <div className="space-y-1.5">
            <label
              htmlFor="pg-raw-json"
              className="block text-xs font-medium text-content-secondary"
            >
              Arguments (JSON)
            </label>
            <textarea
              id="pg-raw-json"
              name="argumentsJson"
              rows={7}
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              className="w-full rounded-2xl border border-border-default bg-canvas p-3.5 font-mono text-xs text-content-primary outline-none focus:border-accent"
              placeholder="{}"
            />
          </div>
        )}

        {/* Execution Options */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
          <label className="flex items-center gap-2 text-xs text-content-secondary cursor-pointer">
            <input
              type="checkbox"
              name="readonlyMode"
              checked={readonlyMode}
              onChange={(e) => setReadonlyMode(e.target.checked)}
              className="rounded border-border-default accent-accent"
            />
            <span>
              Run in read-only mode (
              <code className="font-mono">/mcp-readonly</code>)
            </span>
          </label>

          <div className="flex items-center gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={onClose}>
              Close
            </Button>
            <Button type="submit" size="sm" isLoading={running}>
              <Play className="h-3.5 w-3.5" />
              <span>Run Tool</span>
            </Button>
          </div>
        </div>

        {/* Request / Validation Error */}
        {errorMsg && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="break-words">{errorMsg}</span>
          </div>
        )}

        {/* Result Viewer */}
        {result && (
          <div className="space-y-3 rounded-2xl border border-border-subtle bg-canvas p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                {result.ok ? (
                  <Badge variant="success">
                    <CheckCircle2 className="h-3 w-3" />
                    Success
                  </Badge>
                ) : (
                  <Badge variant="danger">
                    <XCircle className="h-3 w-3" />
                    Error
                  </Badge>
                )}
                <Badge variant="default">
                  <Clock className="h-3 w-3" />
                  {result.durationMs}ms
                </Badge>
                <Badge variant={result.readonly ? "info" : "outline"}>
                  {result.readonly ? "read-only" : "read/write"}
                </Badge>
              </div>

              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={handleCopyOutput}
              >
                {copiedOutput ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-success" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy Output</span>
                  </>
                )}
              </Button>
            </div>

            <div className="space-y-2">
              {result.content.map((block, idx) => (
                <pre
                  key={idx}
                  className={cn(
                    "max-h-72 overflow-auto rounded-xl border p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words",
                    result.isError
                      ? "border-danger-border bg-danger-subtle/30 text-danger"
                      : "border-border-subtle bg-surface text-content-primary",
                  )}
                >
                  {block.type === "text" && typeof block.text === "string"
                    ? formatBlockText(block.text)
                    : JSON.stringify(block, null, 2)}
                </pre>
              ))}
            </div>

            {result.structuredContent !== undefined && (
              <div className="space-y-1.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-content-muted">
                  Structured Content
                </div>
                <pre className="max-h-60 overflow-auto rounded-xl border border-border-subtle bg-surface p-3 font-mono text-[11px] leading-relaxed text-content-secondary">
                  {JSON.stringify(result.structuredContent, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </form>
    </Modal>
  );
}
