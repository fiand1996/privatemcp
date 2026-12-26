import type { JobStatus } from "./enums.js";

export interface AsyncJobRecord {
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
  durationMs: number;
  truncated: boolean;
}

export interface AsyncJobDetail extends AsyncJobRecord {
  stdout: string;
  stderr: string;
}
