import { z } from "zod";
import { McpScope } from "@repo/contracts";
import { ServersService } from "../../../../servers/service/servers.service.js";
import { PolicyService } from "../../../../servers/service/policy.service.js";
import { JobsService } from "../../../../jobs/service/jobs.service.js";
import { defineTool } from "../../../core/define-module.js";

export const execTools = [
  defineTool({
    name: "exec_command",
    title: "Execute Shell Command",
    description:
      "Execute a shell command on an authorized server (requires mcp:exec). Note: path guardrails apply to cwd only and do not sandbox shell expressions.",
    requiredScope: McpScope.EXEC,
    readonlyAvailable: false,
    risk: "high",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      command: z.string().describe("Shell command to execute"),
      cwd: z.string().optional().describe("Optional working directory"),
      timeout_ms: z
        .number()
        .int()
        .min(1000)
        .max(300000)
        .optional()
        .describe("Optional command timeout in milliseconds"),
    },
    exampleArgs: {
      server_id: "srv_local",
      command: "df -h",
      timeout_ms: 15000,
    },
    handler: async ({ server_id, command, cwd, timeout_ms }) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedCwd = cwd
        ? await PolicyService.assertRealPathAllowed(record, executor, cwd)
        : undefined;
      PolicyService.assertCommandAllowed(record, command);
      return executor.exec(command, {
        cwd: resolvedCwd,
        timeoutMs: timeout_ms,
      });
    },
  }),

  defineTool({
    name: "exec_async",
    title: "Start Async Background Command",
    description:
      "Start a long-running shell command in the background (up to 30 min) and return a job_id immediately (requires mcp:exec). Note: path guardrails apply to cwd only and do not sandbox shell expressions.",
    requiredScope: McpScope.EXEC,
    readonlyAvailable: false,
    risk: "high",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      server_id: z.string().describe("Target server ID"),
      command: z.string().describe("Shell command to run in the background"),
      cwd: z.string().optional().describe("Optional working directory"),
      timeout_ms: z
        .number()
        .int()
        .min(1000)
        .max(1_800_000)
        .optional()
        .describe("Optional timeout in ms (default 600000 = 10 min, max 30 min)"),
    },
    exampleArgs: {
      server_id: "srv_local",
      command: "docker compose build --no-cache",
      cwd: "/opt/apps/privatemcp",
    },
    handler: async ({ server_id, command, cwd, timeout_ms }, ctx) => {
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedCwd = cwd
        ? await PolicyService.assertRealPathAllowed(record, executor, cwd)
        : undefined;
      PolicyService.assertCommandAllowed(record, command);
      return JobsService.startJob({
        serverId: server_id,
        command,
        cwd: resolvedCwd,
        timeoutMs: timeout_ms,
        userId: ctx.token.userId,
        userName: ctx.token.userName,
        clientId: ctx.token.clientId,
        clientName: ctx.token.clientName,
      });
    },
  }),

  defineTool({
    name: "get_job_status",
    title: "Get Async Job Status & Output",
    description:
      "Inspect status, exit code, duration, and latest stdout/stderr of a background job started with exec_async.",
    requiredScope: McpScope.READ,
    readonlyAvailable: true,
    risk: "low",
    inputSchema: {
      job_id: z.string().describe("Job ID returned by exec_async"),
      tail_lines: z
        .number()
        .int()
        .min(1)
        .max(2000)
        .optional()
        .describe(
          "Return only the last N lines of stdout/stderr (default 100)",
        ),
    },
    exampleArgs: { job_id: "job_abc123", tail_lines: 100 },
    auditMeta: ({ job_id, tail_lines }) => ({
      serverId: null,
      args: { job_id, tail_lines },
    }),
    handler: async ({ job_id, tail_lines }, ctx) =>
      JobsService.getJobForMcp(
        job_id,
        ctx.token.userId,
        ctx.token.allowedServerIds,
        tail_lines ?? 100,
      ),
  }),

  defineTool({
    name: "cancel_job",
    title: "Cancel Running Async Job",
    description:
      "Cancel a running background job started by exec_async (requires mcp:exec).",
    requiredScope: McpScope.EXEC,
    readonlyAvailable: false,
    risk: "medium",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      job_id: z.string().describe("Running job ID to cancel"),
    },
    exampleArgs: { job_id: "job_abc123" },
    auditMeta: ({ job_id }) => ({
      serverId: null,
      args: { job_id },
    }),
    handler: async ({ job_id }, ctx) =>
      JobsService.cancelJobForMcp(
        job_id,
        ctx.token.userId,
        ctx.token.allowedServerIds,
      ),
  }),
];
