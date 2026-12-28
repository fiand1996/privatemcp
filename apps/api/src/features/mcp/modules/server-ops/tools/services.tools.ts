import { z } from "zod";
import { McpScope } from "@repo/contracts";
import { ServersService } from "../../../../servers/service/servers.service.js";
import { PolicyService } from "../../../../servers/service/policy.service.js";
import { defineTool } from "../../../core/define-module.js";
import {
  assertSafeContainer,
  assertSafeUnit,
  parseSystemdListOutput,
} from "../helpers.js";

const SYSTEMD_RO_ACTIONS = ["list", "status", "logs"] as const;
const SYSTEMD_ALL_ACTIONS = [
  "list",
  "status",
  "logs",
  "start",
  "stop",
  "restart",
  "reload",
] as const;

const DOCKER_RO_ACTIONS = ["ps", "logs", "inspect", "stats"] as const;
const DOCKER_ALL_ACTIONS = [
  "ps",
  "logs",
  "inspect",
  "stats",
  "start",
  "stop",
  "restart",
] as const;

const COMPOSE_RO_ACTIONS = ["ps", "logs"] as const;
const COMPOSE_ALL_ACTIONS = [
  "ps",
  "logs",
  "up",
  "pull",
  "restart",
  "down",
] as const;

export const serviceTools = [
  defineTool({
    name: "systemd_manage",
    title: "Manage & Inspect Systemd Services",
    description: ({ readonlyEndpoint }) =>
      readonlyEndpoint
        ? "List systemd services as structured JSON (with state/pattern/limit filters), inspect unit status, or read journalctl logs."
        : "List/inspect systemd services and journalctl logs (mcp:read), or start/stop/restart/reload units with optional sudo -n (mcp:exec).",
    catalogScope: McpScope.READ,
    requiredScope: ({ action }) =>
      action === "start" ||
      action === "stop" ||
      action === "restart" ||
      action === "reload"
        ? McpScope.EXEC
        : McpScope.READ,
    readonlyAvailable: true,
    risk: "medium",
    annotations: ({ readonlyEndpoint }) => ({
      readOnlyHint: readonlyEndpoint,
      destructiveHint: !readonlyEndpoint,
      idempotentHint: readonlyEndpoint,
      openWorldHint: false,
    }),
    inputSchema: ({ readonlyEndpoint }: { readonlyEndpoint: boolean }) => ({
      server_id: z.string().describe("Target server ID"),
      action: z
        .enum(
          readonlyEndpoint
            ? (SYSTEMD_RO_ACTIONS as unknown as typeof SYSTEMD_ALL_ACTIONS)
            : SYSTEMD_ALL_ACTIONS,
        )
        .describe("Systemd action to perform"),
      unit: z
        .string()
        .optional()
        .describe("Systemd unit name (required except for 'list')"),
      state: z
        .enum(["running", "failed", "exited", "active", "inactive"])
        .optional()
        .describe("Optional state filter for 'list' action"),
      pattern: z
        .string()
        .optional()
        .describe(
          "Optional unit name substring or glob filter (e.g. '*docker*') for 'list'",
        ),
      limit: z
        .number()
        .int()
        .min(1)
        .max(200)
        .optional()
        .describe("Maximum units returned for 'list' (default 50)"),
      lines: z
        .number()
        .int()
        .min(1)
        .max(500)
        .optional()
        .describe("Number of log lines for 'logs' action (default 50)"),
      use_sudo: z
        .boolean()
        .optional()
        .describe("Run mutating action with non-interactive 'sudo -n'"),
    }),
    exampleArgs: {
      server_id: "srv_local",
      action: "list",
      state: "failed",
      limit: 20,
    },
    handler: async (
      { server_id, action, unit, state, pattern, limit, lines, use_sudo },
      ctx,
    ) => {
      const isMutating =
        action === "start" ||
        action === "stop" ||
        action === "restart" ||
        action === "reload";
      if (ctx.readonlyEndpoint && isMutating) {
        throw new Error(
          `Access denied: action '${action}' is not allowed on /mcp-readonly`,
        );
      }
      const { record, executor } = ServersService.getExecutor(server_id);
      if (action === "list") {
        const res = await executor.exec(
          "systemctl list-units --type=service --all --no-pager --no-legend",
        );
        if (res.exitCode !== 0 && !res.stdout) return res;
        return parseSystemdListOutput(res.stdout, {
          state,
          pattern,
          limit,
        });
      }
      const safeUnit = assertSafeUnit(unit);
      if (action === "status") {
        return executor.exec(`systemctl status ${safeUnit} --no-pager -n 20`);
      }
      if (action === "logs") {
        const n = Math.max(1, Math.min(lines ?? 50, 500));
        return executor.exec(`journalctl -u ${safeUnit} -n ${n} --no-pager`);
      }
      const prefix = use_sudo ? "sudo -n " : "";
      const cmd = `${prefix}systemctl ${action} ${safeUnit}`;
      PolicyService.assertCommandAllowed(record, cmd);
      return executor.exec(cmd);
    },
  }),

  defineTool({
    name: "docker_manage",
    title: "Manage & Inspect Docker Containers",
    description: ({ readonlyEndpoint }) =>
      readonlyEndpoint
        ? "List containers (ps), read logs, inspect config, or view resource stats."
        : "List/inspect Docker containers, logs, and stats (mcp:read), or start/stop/restart containers (mcp:exec).",
    catalogScope: McpScope.READ,
    requiredScope: ({ action }) =>
      action === "start" || action === "stop" || action === "restart"
        ? McpScope.EXEC
        : McpScope.READ,
    readonlyAvailable: true,
    risk: "medium",
    annotations: ({ readonlyEndpoint }) => ({
      readOnlyHint: readonlyEndpoint,
      destructiveHint: !readonlyEndpoint,
      idempotentHint: readonlyEndpoint,
      openWorldHint: false,
    }),
    inputSchema: ({ readonlyEndpoint }: { readonlyEndpoint: boolean }) => ({
      server_id: z.string().describe("Target server ID"),
      action: z
        .enum(
          readonlyEndpoint
            ? (DOCKER_RO_ACTIONS as unknown as typeof DOCKER_ALL_ACTIONS)
            : DOCKER_ALL_ACTIONS,
        )
        .describe("Docker action to perform"),
      container: z
        .string()
        .optional()
        .describe(
          "Container name or ID (required for logs, inspect, start, stop, restart)",
        ),
      lines: z
        .number()
        .int()
        .min(1)
        .max(1000)
        .optional()
        .describe("Tail line count for 'logs' (default 100)"),
      all: z
        .boolean()
        .optional()
        .describe("Include stopped containers for 'ps' (default false)"),
    }),
    exampleArgs: { server_id: "srv_local", action: "ps", all: true },
    handler: async ({ server_id, action, container, lines, all }, ctx) => {
      const isMutating =
        action === "start" || action === "stop" || action === "restart";
      if (ctx.readonlyEndpoint && isMutating) {
        throw new Error(
          `Access denied: action '${action}' is not allowed on /mcp-readonly`,
        );
      }
      const { record, executor } = ServersService.getExecutor(server_id);
      if (action === "ps") {
        return executor.exec(
          `docker ps ${all ? "-a " : ""}--format 'table {{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}'`,
        );
      }
      if (action === "stats") {
        const target = container ? ` ${assertSafeContainer(container)}` : "";
        return executor.exec(
          `docker stats --no-stream${target} --format 'table {{.Name}}\\t{{.CPUPerc}}\\t{{.MemUsage}}\\t{{.MemPerc}}\\t{{.NetIO}}'`,
        );
      }
      const safeContainer = assertSafeContainer(container);
      if (action === "logs") {
        const n = Math.max(1, Math.min(lines ?? 100, 1000));
        return executor.exec(
          `docker logs --tail ${n} --timestamps ${safeContainer}`,
        );
      }
      if (action === "inspect") {
        return executor.exec(`docker inspect ${safeContainer}`);
      }
      const cmd = `docker ${action} ${safeContainer}`;
      PolicyService.assertCommandAllowed(record, cmd);
      return executor.exec(cmd);
    },
  }),

  defineTool({
    name: "docker_compose",
    title: "Manage Docker Compose Stacks",
    description: ({ readonlyEndpoint }) =>
      readonlyEndpoint
        ? "Inspect Docker Compose stack status (ps) or logs in a project directory."
        : "Inspect Compose stacks (mcp:read) or run up -d, pull, restart, down (mcp:exec).",
    catalogScope: McpScope.READ,
    requiredScope: ({ action }) =>
      action === "up" ||
      action === "pull" ||
      action === "restart" ||
      action === "down"
        ? McpScope.EXEC
        : McpScope.READ,
    readonlyAvailable: true,
    risk: "high",
    inputSchema: ({ readonlyEndpoint }: { readonlyEndpoint: boolean }) => ({
      server_id: z.string().describe("Target server ID"),
      project_dir: z
        .string()
        .describe(
          "Absolute directory path containing docker-compose.yml / compose.yml",
        ),
      action: z
        .enum(
          readonlyEndpoint
            ? (COMPOSE_RO_ACTIONS as unknown as typeof COMPOSE_ALL_ACTIONS)
            : COMPOSE_ALL_ACTIONS,
        )
        .describe("Compose action to run"),
      service: z
        .string()
        .optional()
        .describe("Optional Compose service name"),
      lines: z
        .number()
        .int()
        .min(1)
        .max(1000)
        .optional()
        .describe("Tail line count for 'logs' (default 100)"),
    }),
    exampleArgs: {
      server_id: "srv_local",
      project_dir: "/opt/stacks/app",
      action: "ps",
    },
    handler: async ({ server_id, project_dir, action, service, lines }, ctx) => {
      const isMutating =
        action === "up" ||
        action === "pull" ||
        action === "restart" ||
        action === "down";
      if (ctx.readonlyEndpoint && isMutating) {
        throw new Error(
          `Access denied: action '${action}' is not allowed on /mcp-readonly`,
        );
      }
      const { record, executor } = ServersService.getExecutor(server_id);
      const resolvedProjectDir = await PolicyService.assertRealPathAllowed(
        record,
        executor,
        project_dir,
      );
      const svcArg = service ? ` ${assertSafeContainer(service)}` : "";

      let cmd: string;
      if (action === "ps") {
        cmd = `docker compose ps -a${svcArg}`;
      } else if (action === "logs") {
        const n = Math.max(1, Math.min(lines ?? 100, 1000));
        cmd = `docker compose logs --tail ${n} --timestamps${svcArg}`;
      } else if (action === "up") {
        cmd = `docker compose up -d${svcArg}`;
      } else if (action === "pull") {
        cmd = `docker compose pull${svcArg}`;
      } else if (action === "restart") {
        cmd = `docker compose restart${svcArg}`;
      } else {
        cmd = `docker compose down${svcArg}`;
      }

      if (isMutating) {
        PolicyService.assertCommandAllowed(record, cmd);
      }

      return executor.exec(cmd, {
        cwd: resolvedProjectDir,
        timeoutMs: action === "pull" || action === "up" ? 180_000 : 60_000,
      });
    },
  }),
];
