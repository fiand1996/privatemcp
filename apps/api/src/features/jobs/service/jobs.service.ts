import {
  JobStatus,
  SseEventType,
  UserRole,
  type AsyncJobDetail,
  type AsyncJobRecord,
  type UserProfile,
} from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { randomId } from "../../../common/crypto/index.js";
import { ForbiddenError, NotFoundError } from "../../../common/errors/index.js";
import { sseManager } from "../../../common/sse/sse-manager.js";
import { ServersService } from "../../servers/service/servers.service.js";
import type { BackgroundExecHandle } from "../../servers/drivers/server-driver.interface.js";

interface InternalJob {
  id: string;
  serverId: string;
  serverName: string;
  userId: string;
  userName: string;
  clientId: string;
  clientName: string;
  command: string;
  cwd: string | null;
  status: JobStatus;
  exitCode: number | null;
  errorMessage: string | null;
  startedAt: number;
  finishedAt: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  handle: BackgroundExecHandle;
  timer: NodeJS.Timeout;
}

const MAX_STORED_JOBS = 100;
const jobsMap = new Map<string, InternalJob>();

function appendTailBounded(
  existing: string,
  chunk: string,
  maxBytes: number,
): { value: string; truncated: boolean } {
  const combined = existing + chunk;
  if (combined.length <= maxBytes) {
    return { value: combined, truncated: false };
  }
  return {
    value: combined.slice(combined.length - maxBytes),
    truncated: true,
  };
}

function toRecord(job: InternalJob): AsyncJobRecord {
  const end = job.finishedAt ?? Date.now();
  return {
    id: job.id,
    serverId: job.serverId,
    serverName: job.serverName,
    userId: job.userId,
    userName: job.userName,
    clientId: job.clientId,
    clientName: job.clientName,
    command: job.command,
    cwd: job.cwd,
    status: job.status,
    exitCode: job.exitCode,
    errorMessage: job.errorMessage,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    durationMs: Math.max(0, end - job.startedAt),
    truncated: job.truncated,
  };
}

function toDetail(job: InternalJob, tailLines?: number): AsyncJobDetail {
  let stdout = job.stdout;
  let stderr = job.stderr;

  if (tailLines !== undefined && tailLines > 0) {
    const sliceTail = (text: string) => {
      const lines = text.split("\n");
      return lines.length > tailLines
        ? lines.slice(-tailLines).join("\n")
        : text;
    };
    stdout = sliceTail(stdout);
    stderr = sliceTail(stderr);
  }

  return {
    ...toRecord(job),
    stdout,
    stderr,
  };
}

function pruneOldJobs(): void {
  if (jobsMap.size <= MAX_STORED_JOBS) return;
  const finished = Array.from(jobsMap.values())
    .filter((j) => j.status !== JobStatus.RUNNING)
    .sort((a, b) => (a.finishedAt ?? a.startedAt) - (b.finishedAt ?? b.startedAt));

  for (const job of finished) {
    if (jobsMap.size <= MAX_STORED_JOBS) break;
    jobsMap.delete(job.id);
  }
}

export class JobsService {
  static startJob(params: {
    serverId: string;
    command: string;
    cwd?: string;
    timeoutMs?: number;
    userId: string;
    userName: string;
    clientId: string;
    clientName: string;
  }): AsyncJobRecord {
    const { record: server, executor } = ServersService.getExecutor(params.serverId);
    const id = randomId("job");
    const startedAt = Date.now();
    const timeoutMs = Math.max(
      1000,
      Math.min(params.timeoutMs ?? 600_000, 1_800_000),
    );
    const maxBytes = CONFIG.MCP.MAX_OUTPUT_BYTES;

    const jobHolder: { current?: InternalJob } = {};

    const finalize = (
      status: JobStatus,
      exitCode: number | null,
      errorMessage: string | null,
    ) => {
      const job = jobHolder.current;
      if (!job || job.status !== JobStatus.RUNNING) return;
      clearTimeout(job.timer);
      job.status = status;
      job.exitCode = exitCode;
      job.errorMessage = errorMessage;
      job.finishedAt = Date.now();
      sseManager.sendToUserAndAdmins(
        job.userId,
        SseEventType.JOB_UPDATED,
        toRecord(job),
      );
    };

    const handle = executor.startBackgroundExec(
      params.command,
      { cwd: params.cwd, timeoutMs },
      {
        onStdout: (chunk) => {
          const job = jobHolder.current;
          if (!job) return;
          const res = appendTailBounded(job.stdout, chunk, maxBytes);
          job.stdout = res.value;
          if (res.truncated) job.truncated = true;
        },
        onStderr: (chunk) => {
          const job = jobHolder.current;
          if (!job) return;
          const res = appendTailBounded(job.stderr, chunk, maxBytes);
          job.stderr = res.value;
          if (res.truncated) job.truncated = true;
        },
        onExit: (exitCode) => {
          finalize(
            exitCode === 0 ? JobStatus.COMPLETED : JobStatus.FAILED,
            exitCode,
            exitCode === 0 ? null : `Command exited with status ${exitCode}`,
          );
        },
        onError: (err) => {
          finalize(JobStatus.FAILED, null, err.message);
        },
      },
    );

    const timer = setTimeout(() => {
      handle.cancel();
      finalize(
        JobStatus.TIMED_OUT,
        null,
        `Async job timed out after ${timeoutMs}ms`,
      );
    }, timeoutMs);
    timer.unref();

    const jobRef: InternalJob = {
      id,
      serverId: server.id,
      serverName: server.name,
      userId: params.userId,
      userName: params.userName,
      clientId: params.clientId,
      clientName: params.clientName,
      command: params.command,
      cwd: params.cwd ?? null,
      status: JobStatus.RUNNING,
      exitCode: null,
      errorMessage: null,
      startedAt,
      finishedAt: null,
      stdout: "",
      stderr: "",
      truncated: false,
      handle,
      timer,
    };

    jobHolder.current = jobRef;
    jobsMap.set(id, jobRef);
    pruneOldJobs();

    const rec = toRecord(jobRef);
    sseManager.sendToUserAndAdmins(jobRef.userId, SseEventType.JOB_UPDATED, rec);
    return rec;
  }

  static getJobForMcp(
    jobId: string,
    userId: string,
    allowedServerIds: string[],
    tailLines?: number,
  ): AsyncJobDetail {
    const job = jobsMap.get(jobId);
    if (!job) {
      throw new NotFoundError(`Async job '${jobId}' not found`);
    }
    if (job.userId !== userId || !allowedServerIds.includes(job.serverId)) {
      throw new ForbiddenError(
        `Access denied: job '${jobId}' does not belong to this authorized session`,
      );
    }
    return toDetail(job, tailLines);
  }

  static cancelJobForMcp(
    jobId: string,
    userId: string,
    allowedServerIds: string[],
  ): AsyncJobRecord {
    const job = jobsMap.get(jobId);
    if (!job) {
      throw new NotFoundError(`Async job '${jobId}' not found`);
    }
    if (job.userId !== userId || !allowedServerIds.includes(job.serverId)) {
      throw new ForbiddenError(
        `Access denied: job '${jobId}' does not belong to this authorized session`,
      );
    }
    if (job.status === JobStatus.RUNNING) {
      clearTimeout(job.timer);
      job.handle.cancel();
      job.status = JobStatus.CANCELLED;
      job.finishedAt = Date.now();
      job.errorMessage = "Cancelled by user";
      sseManager.sendToUserAndAdmins(
        job.userId,
        SseEventType.JOB_UPDATED,
        toRecord(job),
      );
    }
    return toRecord(job);
  }

  static listForDashboard(actor: UserProfile): AsyncJobRecord[] {
    const all = Array.from(jobsMap.values()).sort(
      (a, b) => b.startedAt - a.startedAt,
    );
    const visible =
      actor.role === UserRole.ADMIN
        ? all
        : all.filter((j) => j.userId === actor.id);
    return visible.map(toRecord);
  }

  static getForDashboard(jobId: string, actor: UserProfile): AsyncJobDetail {
    const job = jobsMap.get(jobId);
    if (!job) throw new NotFoundError(`Job '${jobId}' not found`);
    if (actor.role !== UserRole.ADMIN && job.userId !== actor.id) {
      throw new ForbiddenError("You can only inspect your own jobs");
    }
    return toDetail(job);
  }

  static cancelForDashboard(jobId: string, actor: UserProfile): AsyncJobRecord {
    const job = jobsMap.get(jobId);
    if (!job) throw new NotFoundError(`Job '${jobId}' not found`);
    if (actor.role !== UserRole.ADMIN && job.userId !== actor.id) {
      throw new ForbiddenError("You can only cancel your own jobs");
    }
    if (job.status === JobStatus.RUNNING) {
      clearTimeout(job.timer);
      job.handle.cancel();
      job.status = JobStatus.CANCELLED;
      job.finishedAt = Date.now();
      job.errorMessage = `Cancelled by ${actor.name}`;
      sseManager.sendToUserAndAdmins(
        job.userId,
        SseEventType.JOB_UPDATED,
        toRecord(job),
      );
    }
    return toRecord(job);
  }

  static cancelAllRunning(reason = "Cancelled due to server shutdown"): number {
    let cancelled = 0;
    for (const job of jobsMap.values()) {
      if (job.status !== JobStatus.RUNNING) continue;
      clearTimeout(job.timer);
      try {
        job.handle.cancel();
      } catch {
        // ignore cancellation errors during shutdown
      }
      job.status = JobStatus.CANCELLED;
      job.finishedAt = Date.now();
      job.errorMessage = reason;
      sseManager.sendToUserAndAdmins(
        job.userId,
        SseEventType.JOB_UPDATED,
        toRecord(job),
      );
      cancelled += 1;
    }
    return cancelled;
  }
}
