import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Cpu,
  Eye,
  PlugZap,
  RefreshCw,
  RotateCcw,
  Square,
  Terminal,
} from "lucide-react";
import {
  JobStatus,
  UpstreamTransport,
  type AsyncJobDetail,
  type AsyncJobRecord,
  type DashboardRuntimeResponse,
  type EvictProviderPoolResult,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { Modal } from "../../common/components/ui/Modal";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn, formatRelativeTime } from "../../common/lib/utils";

interface LiveRuntimeCardProps {
  runtime: DashboardRuntimeResponse | null;
  loading: boolean;
  canControl: boolean;
  onRefresh: () => void;
}

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "0ms";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const secs = Math.floor(ms / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const remSecs = secs % 60;
  if (mins < 60) return remSecs > 0 ? `${mins}m ${remSecs}s` : `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
}

function formatIdleWindow(ms: number): string {
  if (ms < 60_000) return `${Math.round(ms / 1000)}s idle TTL`;
  return `${Math.round(ms / 60_000)}m idle TTL`;
}

function getTransportBadge(transport: UpstreamTransport): {
  label: string;
  variant: "info" | "accent" | "default";
} {
  switch (transport) {
    case UpstreamTransport.STREAMABLE_HTTP:
      return { label: "HTTP", variant: "info" };
    case UpstreamTransport.SSE:
      return { label: "SSE", variant: "accent" };
    case UpstreamTransport.STDIO:
      return { label: "stdio", variant: "default" };
  }
}

function getJobStatusBadge(status: JobStatus): {
  label: string;
  variant: "info" | "success" | "danger" | "warning";
} {
  switch (status) {
    case JobStatus.RUNNING:
      return { label: "Running", variant: "info" };
    case JobStatus.COMPLETED:
      return { label: "Completed", variant: "success" };
    case JobStatus.CANCELLED:
      return { label: "Cancelled", variant: "warning" };
    case JobStatus.TIMED_OUT:
      return { label: "Timed out", variant: "danger" };
    case JobStatus.FAILED:
      return { label: "Failed", variant: "danger" };
  }
}

export function LiveRuntimeCard({
  runtime,
  loading,
  canControl,
  onRefresh,
}: LiveRuntimeCardProps) {
  const navigate = useNavigate();
  const toast = useToast();

  const [evictingId, setEvictingId] = useState<string | null>(null);
  const [cancellingJobId, setCancellingJobId] = useState<string | null>(null);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [jobDetail, setJobDetail] = useState<AsyncJobDetail | null>(null);
  const [jobDetailLoading, setJobDetailLoading] = useState(false);

  const loadJobDetail = useCallback(
    async (jobId: string, silent = false) => {
      if (!silent) setJobDetailLoading(true);
      try {
        const res = await apiRequest<{ job: AsyncJobDetail }>(`/jobs/${jobId}`);
        setJobDetail(res.job);
      } catch (err: unknown) {
        if (!silent) {
          toast.error(
            "Failed to load job output",
            err instanceof Error ? err.message : undefined,
          );
        }
      } finally {
        if (!silent) setJobDetailLoading(false);
      }
    },
    [toast],
  );

  useEffect(() => {
    if (!selectedJobId) {
      setJobDetail(null);
      return;
    }
    void loadJobDetail(selectedJobId);
  }, [selectedJobId, loadJobDetail]);

  // Refresh open output modal whenever the runtime snapshot updates for that job
  useEffect(() => {
    if (!selectedJobId || !runtime) return;
    const match = runtime.jobs.find((j) => j.id === selectedJobId);
    if (match) {
      void loadJobDetail(selectedJobId, true);
    }
  }, [selectedJobId, runtime, loadJobDetail]);

  const poolEntries = useMemo(() => {
    if (!runtime) return [];
    const httpItems = runtime.httpSessions.map((s) => ({
      key: `http:${s.providerId}`,
      providerId: s.providerId,
      providerName: s.providerName,
      providerSlug: s.providerSlug,
      transport: s.transport,
      pid: null as number | null,
      connectedAt: s.connectedAt,
      lastUsedAt: s.lastUsedAt,
      idleTimeoutMs: s.idleTimeoutMs,
    }));
    const stdioItems = runtime.stdioProcesses.map((p) => ({
      key: `stdio:${p.providerId}`,
      providerId: p.providerId,
      providerName: p.providerName,
      providerSlug: p.providerSlug,
      transport: p.transport,
      pid: p.pid,
      connectedAt: p.connectedAt,
      lastUsedAt: p.lastUsedAt,
      idleTimeoutMs: p.idleTimeoutMs,
    }));
    return [...httpItems, ...stdioItems].sort(
      (a, b) => b.lastUsedAt - a.lastUsedAt,
    );
  }, [runtime]);

  const runningJobCount = useMemo(
    () =>
      (runtime?.jobs ?? []).filter((j) => j.status === JobStatus.RUNNING)
        .length,
    [runtime?.jobs],
  );

  const handleEvictPool = async (providerId: string, providerName: string) => {
    setEvictingId(providerId);
    try {
      const res = await apiRequest<EvictProviderPoolResult>(
        `/providers/${providerId}/pool/evict`,
        { method: "POST" },
      );
      toast.success(
        "Session evicted",
        res.evicted
          ? `Reset active pooled session for ${providerName}.`
          : `No active session remained for ${providerName}.`,
      );
      onRefresh();
    } catch (err: unknown) {
      toast.error(
        "Failed to evict session",
        err instanceof Error ? err.message : undefined,
      );
    } finally {
      setEvictingId(null);
    }
  };

  const handleCancelJob = async (job: AsyncJobRecord) => {
    setCancellingJobId(job.id);
    try {
      await apiRequest<{ job: AsyncJobRecord }>(`/jobs/${job.id}/cancel`, {
        method: "POST",
      });
      toast.success("Job cancelled", `Cancelled background job on ${job.serverName}.`);
      onRefresh();
      if (selectedJobId === job.id) {
        void loadJobDetail(job.id, true);
      }
    } catch (err: unknown) {
      toast.error(
        "Failed to cancel job",
        err instanceof Error ? err.message : undefined,
      );
    } finally {
      setCancellingJobId(null);
    }
  };

  return (
    <>
      <Card className="p-4 sm:p-5 space-y-4">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-9 w-9 rounded-xl bg-accent-subtle text-accent flex items-center justify-center shrink-0">
              <Cpu className="h-4.5 w-4.5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-content-primary">
                  Live Runtime
                </h2>
                <Badge variant={poolEntries.length > 0 ? "info" : "default"}>
                  {poolEntries.length} active{" "}
                  {poolEntries.length === 1 ? "pool" : "pools"}
                </Badge>
                <Badge variant={runningJobCount > 0 ? "warning" : "default"}>
                  {runningJobCount} running{" "}
                  {runningJobCount === 1 ? "job" : "jobs"}
                </Badge>
              </div>
              <p className="text-xs text-content-muted">
                Active upstream MCP connections, stdio child processes, and
                async command jobs
              </p>
            </div>
          </div>
        </div>

        {loading && !runtime ? (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <Skeleton className="h-40 rounded-2xl lg:col-span-6" />
            <Skeleton className="h-40 rounded-2xl lg:col-span-6" />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* Left: Active Upstream Pools */}
            <div className="lg:col-span-6 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-content-muted flex items-center gap-1.5">
                  <PlugZap className="h-3.5 w-3.5 text-accent" />
                  <span>Active Upstream Pools</span>
                </h3>
                <span className="text-[11px] text-content-muted tabular-nums">
                  {runtime?.httpSessions.length ?? 0} HTTP/SSE ·{" "}
                  {runtime?.stdioProcesses.length ?? 0} stdio
                </span>
              </div>

              {poolEntries.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-border-default bg-canvas/50 px-4 py-8 text-center text-xs text-content-muted">
                  No active upstream HTTP/SSE sessions or stdio child processes
                  right now.
                </div>
              ) : (
                <div className="divide-y divide-border-subtle overflow-hidden rounded-2xl border border-border-subtle bg-canvas/60">
                  {poolEntries.map((entry) => {
                    const transportBadge = getTransportBadge(entry.transport);
                    return (
                      <div
                        key={entry.key}
                        className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs transition-colors hover:bg-surface-hover/50"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {entry.providerSlug ? (
                              <button
                                type="button"
                                onClick={() =>
                                  navigate(`/providers/${entry.providerId}`)
                                }
                                className="font-semibold text-content-primary hover:text-accent hover:underline truncate cursor-pointer"
                              >
                                {entry.providerName}
                              </button>
                            ) : (
                              <span className="font-semibold text-content-primary truncate">
                                {entry.providerName}
                              </span>
                            )}
                            <Badge variant={transportBadge.variant}>
                              {transportBadge.label}
                            </Badge>
                            {entry.pid !== null && (
                              <Badge variant="default">PID {entry.pid}</Badge>
                            )}
                          </div>
                          <div className="mt-0.5 text-[11px] text-content-muted truncate">
                            Active {formatRelativeTime(entry.lastUsedAt)} ·
                            Connected {formatRelativeTime(entry.connectedAt)} ·{" "}
                            {formatIdleWindow(entry.idleTimeoutMs)}
                          </div>
                        </div>

                        {canControl && (
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={evictingId === entry.providerId}
                            onClick={() =>
                              void handleEvictPool(
                                entry.providerId,
                                entry.providerName,
                              )
                            }
                            title="Evict and reset pooled session"
                            className="shrink-0"
                          >
                            <RotateCcw
                              className={cn(
                                "h-3.5 w-3.5",
                                evictingId === entry.providerId &&
                                  "animate-spin",
                              )}
                            />
                            <span>Reset</span>
                          </Button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Right: Background Jobs (exec_async) */}
            <div className="lg:col-span-6 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-content-muted flex items-center gap-1.5">
                  <Terminal className="h-3.5 w-3.5 text-accent" />
                  <span>Background Jobs</span>
                </h3>
                <span className="text-[11px] text-content-muted tabular-nums">
                  {runtime?.jobs.length ?? 0} tracked
                </span>
              </div>

              {!runtime || runtime.jobs.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-border-default bg-canvas/50 px-4 py-8 text-center text-xs text-content-muted">
                  No background <code className="font-mono">exec_async</code>{" "}
                  jobs have run yet.
                </div>
              ) : (
                <div className="divide-y divide-border-subtle overflow-hidden rounded-2xl border border-border-subtle bg-canvas/60">
                  {runtime.jobs.slice(0, 8).map((job) => {
                    const statusBadge = getJobStatusBadge(job.status);
                    const isRunning = job.status === JobStatus.RUNNING;
                    return (
                      <div
                        key={job.id}
                        className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs transition-colors hover:bg-surface-hover/50"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant={statusBadge.variant}>
                              {statusBadge.label}
                            </Badge>
                            <Badge variant="default">{job.serverName}</Badge>
                            <span className="text-[11px] text-content-muted tabular-nums">
                              {formatDuration(job.durationMs)}
                            </span>
                          </div>
                          <code className="mt-1 block font-mono text-[11px] text-content-primary truncate">
                            {job.command}
                          </code>
                          <div className="mt-0.5 text-[11px] text-content-muted truncate">
                            Started {formatRelativeTime(job.startedAt)} by{" "}
                            {job.userName}
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setSelectedJobId(job.id)}
                          >
                            <Eye className="h-3.5 w-3.5" />
                            <span>Output</span>
                          </Button>
                          {canControl && isRunning && (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={cancellingJobId === job.id}
                              onClick={() => void handleCancelJob(job)}
                            >
                              <Square className="h-3 w-3" />
                              <span>Cancel</span>
                            </Button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </Card>

      {/* Job Output Viewer Modal */}
      <Modal
        isOpen={Boolean(selectedJobId)}
        onClose={() => setSelectedJobId(null)}
        title="Background Job Output"
        description={
          jobDetail
            ? `${jobDetail.serverName} · ${jobDetail.id}`
            : selectedJobId ?? undefined
        }
        maxWidth="2xl"
      >
        {jobDetailLoading && !jobDetail ? (
          <div className="space-y-3">
            <Skeleton className="h-12 rounded-xl" />
            <Skeleton className="h-44 rounded-xl" />
          </div>
        ) : !jobDetail ? (
          <div className="py-8 text-center text-xs text-content-muted">
            Job details are no longer available.
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={getJobStatusBadge(jobDetail.status).variant}>
                  {getJobStatusBadge(jobDetail.status).label}
                </Badge>
                {jobDetail.exitCode !== null && (
                  <Badge variant="default">Exit {jobDetail.exitCode}</Badge>
                )}
                <span className="text-content-muted tabular-nums">
                  {formatDuration(jobDetail.durationMs)}
                </span>
                {jobDetail.truncated && (
                  <Badge variant="warning">Output truncated</Badge>
                )}
              </div>

              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={jobDetailLoading}
                  onClick={() => void loadJobDetail(jobDetail.id)}
                >
                  <RefreshCw
                    className={cn(
                      "h-3.5 w-3.5",
                      jobDetailLoading && "animate-spin",
                    )}
                  />
                  <span>Refresh</span>
                </Button>
                {canControl && jobDetail.status === JobStatus.RUNNING && (
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={cancellingJobId === jobDetail.id}
                    onClick={() => void handleCancelJob(jobDetail)}
                  >
                    <Square className="h-3 w-3" />
                    <span>Cancel Job</span>
                  </Button>
                )}
              </div>
            </div>

            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                Command
              </div>
              <pre className="overflow-x-auto rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5 font-mono text-xs text-content-primary">
                {jobDetail.command}
              </pre>
            </div>

            {jobDetail.errorMessage && (
              <div className="rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger">
                {jobDetail.errorMessage}
              </div>
            )}

            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                stdout
              </div>
              <pre className="max-h-60 overflow-auto rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5 font-mono text-xs text-content-primary whitespace-pre-wrap break-words">
                {jobDetail.stdout || "(no stdout output)"}
              </pre>
            </div>

            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-content-muted">
                stderr
              </div>
              <pre className="max-h-48 overflow-auto rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5 font-mono text-xs text-danger whitespace-pre-wrap break-words">
                {jobDetail.stderr || "(no stderr output)"}
              </pre>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
