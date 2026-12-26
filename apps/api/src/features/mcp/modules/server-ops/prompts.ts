import { z } from "zod";
import { definePrompt } from "../../core/define-module.js";

export const serverOpsPrompts = [
  definePrompt({
    name: "server_health_audit",
    title: "Server Health & Security Audit",
    description:
      "Run a read-only health check across system resources, failed systemd services, and Docker containers.",
    argsSchema: {
      server_id: z.string().describe("Target server ID from list_servers"),
    },
    render: ({ server_id }) =>
      `Run a read-only health check on server '${server_id}':
1. Call system_info to inspect OS, uptime, memory, disk usage, and CPU cores.
2. Call systemd_manage (action='list') to check for any failed services.
3. Call docker_manage (action='ps', all=true) and (action='stats') if Docker is running.
4. Summarize issues, resource pressure, and suggested next steps.`,
  }),

  definePrompt({
    name: "diagnose_disk_full",
    title: "Diagnose High Disk Usage",
    description:
      "Safely identify the largest directories and log files consuming disk space without deleting anything.",
    argsSchema: {
      server_id: z.string().describe("Target server ID"),
    },
    render: ({ server_id }) =>
      `Diagnose disk usage on server '${server_id}' safely (do NOT delete files yet):
1. Check disk usage via system_info and/or exec_command ('df -h' and 'du -xh --max-depth=2 /var /opt /home 2>/dev/null | sort -rh | head -n 20').
2. Check Docker disk usage ('docker system df') if Docker is installed.
3. Report top consumers and propose safe cleanup commands for approval.`,
  }),

  definePrompt({
    name: "inspect_service_incident",
    title: "Inspect Service / Container Incident",
    description:
      "Investigate why a systemd unit or Docker container is failing by inspecting status and recent logs.",
    argsSchema: {
      server_id: z.string().describe("Target server ID"),
      service_name: z
        .string()
        .describe("Systemd unit name or Docker container name"),
    },
    render: ({ server_id, service_name }) =>
      `Investigate incident for '${service_name}' on server '${server_id}':
1. Check status and recent logs using systemd_manage (status + logs) and/or docker_manage (ps + logs).
2. Identify root cause errors, timestamps, and exit codes.
3. Suggest concrete fixes before executing any mutating restart/edit.`,
  }),
];
