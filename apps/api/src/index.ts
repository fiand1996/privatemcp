import http from "node:http";
import app from "./app.js";
import {
  assertSecureProductionConfig,
  CONFIG,
} from "./common/config/index.js";
import {
  checkpointAndCloseDatabase,
  checkpointDatabase,
  runMigrations,
} from "./common/db/index.js";
import { createScopedLogger } from "./common/logger/index.js";
import { AuthService } from "./features/auth/service/auth.service.js";
import { ServersService } from "./features/servers/service/servers.service.js";
import { RevisionsService } from "./features/servers/service/revisions.service.js";
import { OAuthService } from "./features/oauth/service/oauth.service.js";
import { JobsService } from "./features/jobs/service/jobs.service.js";
import { UpstreamOAuthService } from "./features/providers/service/upstream-oauth.service.js";
import { stdioProviderPool } from "./features/providers/drivers/stdio-pool.driver.js";
import { upstreamHttpPool } from "./features/providers/drivers/upstream-http.driver.js";
import { closeSsrfDispatcher } from "./features/providers/drivers/ssrf.js";

const log = createScopedLogger("Bootstrap");

let activeServer: http.Server | null = null;
let shuttingDown = false;

async function bootstrap() {
  // 0. Validate production secrets and auth config before starting
  assertSecureProductionConfig();

  // 1. Auto-apply Drizzle SQLite migrations on startup
  runMigrations();

  // 1b. Optionally bootstrap initial admin account from ADMIN_USERNAME / ADMIN_PASSWORD
  AuthService.ensureBootstrapAdminIfConfigured();

  // 2. Seed default local host server only when enabled
  if (CONFIG.ENABLE_LOCAL_SERVER) {
    ServersService.ensureDefaultLocalServer();
  }

  // 3. Prune expired OAuth artifacts & old file revision snapshots periodically
  OAuthService.pruneExpiredArtifacts();
  UpstreamOAuthService.pruneExpiredStates();
  RevisionsService.pruneExpired();
  const pruneTimer = setInterval(() => {
    OAuthService.pruneExpiredArtifacts();
    UpstreamOAuthService.pruneExpiredStates();
    RevisionsService.pruneExpired();
    checkpointDatabase("PASSIVE");
  }, 15 * 60 * 1000);
  pruneTimer.unref();

  const server = http.createServer(app);
  activeServer = server;

  server.listen(CONFIG.PORT, CONFIG.HOSTNAME, () => {
    log.info(
      `PrivateMCP running at ${CONFIG.PUBLIC_URL} (listening on ${CONFIG.HOSTNAME}:${CONFIG.PORT})`,
    );
    log.info(`API v1 + OpenAPI: ${CONFIG.PUBLIC_URL}/api/docs`);
    log.info(`MCP Streamable HTTP (Read/Write): ${CONFIG.PUBLIC_URL}/mcp`);
    log.info(`MCP Streamable HTTP (Read-Only):  ${CONFIG.PUBLIC_URL}/mcp-readonly`);
    log.info(
      `Auth: local username/password enabled (setupRequired: ${AuthService.isSetupRequired()}, OIDC optional: ${CONFIG.OIDC.ENABLED})`,
    );
  });
}

process.on("unhandledRejection", (reason: unknown) => {
  log.error({ err: reason }, "Unhandled Promise Rejection");
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    if (shuttingDown) return;
    shuttingDown = true;
    log.info({ signal }, "Shutting down PrivateMCP...");

    const cancelledJobs = JobsService.cancelAllRunning();
    if (cancelledJobs > 0) {
      log.info({ cancelledJobs }, "Cancelled running async jobs for shutdown");
    }

    const closeHttp = new Promise<void>((resolve) => {
      if (!activeServer) return resolve();
      activeServer.close(() => resolve());
      setTimeout(resolve, 3000).unref();
    });

    void Promise.allSettled([
      closeHttp,
      stdioProviderPool.shutdownAll(),
      upstreamHttpPool.shutdownAll(),
      closeSsrfDispatcher(),
    ]).finally(
      () => {
        checkpointAndCloseDatabase();
        process.exit(0);
      },
    );
  });
}

bootstrap().catch((err) => {
  log.fatal({ err }, "Fatal startup error");
  process.exit(1);
});
