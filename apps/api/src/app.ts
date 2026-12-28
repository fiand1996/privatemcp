import fs from "node:fs";
import path from "node:path";
import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import { CONFIG } from "./common/config/index.js";
import { requestLogger } from "./common/middleware/request-logger.middleware.js";
import { customDomainMiddleware } from "./common/middleware/custom-domain.middleware.js";
import { errorHandler } from "./common/middleware/error.middleware.js";
import {
  getAllowedDashboardOrigins,
  requireSameOriginForCookieMutations,
  securityHeaders,
} from "./common/middleware/security.middleware.js";
import { NotFoundError } from "./common/errors/index.js";
import { openApiRouter } from "./common/openapi/router.js";

// Protocol & MCP Routers
import {
  oauthAdminRouter,
  oauthProtocolRouter,
  wellKnownRouter,
} from "./features/oauth/router/oauth.router.js";
import {
  mcpCustomDomainRootRouter,
  mcpReadonlyRouter,
  mcpRouter,
} from "./features/mcp/router/mcp.router.js";

// API v1 Feature Routers
import { healthRouter } from "./features/health/router/health.router.js";
import { authRouter } from "./features/auth/router/auth.router.js";
import { apiKeysRouter } from "./features/api-keys/router/api-keys.router.js";
import { providersRouter } from "./features/providers/router/providers.router.js";
import { endpointsRouter } from "./features/endpoints/router/endpoints.router.js";
import { serversRouter } from "./features/servers/router/servers.router.js";
import { auditRouter } from "./features/audit/router/audit.router.js";
import { eventsRouter } from "./features/events/router/events.router.js";
import {
  dashboardRouter,
  metricsRouter,
} from "./features/dashboard/router/dashboard.router.js";
import { jobsRouter } from "./features/jobs/router/jobs.router.js";
import { toolsRouter } from "./features/tools/router/tools.router.js";

const app = express();

app.disable("x-powered-by");
app.set("trust proxy", 1);

// 1. Global Security Headers (Clickjacking, nosniff, no-store on API/OAuth)
app.use(securityHeaders);

// 2. Request Parsers
app.use(cookieParser());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// 3. Structured Request Logging (Pino)
app.use(requestLogger);

// 3b. Custom Domain Host Routing for Scoped Endpoints
app.use(customDomainMiddleware);

// 4. Stateless CORS for OAuth 2.1 Discovery/Protocol & MCP Streamable HTTP (NO cookie credentials!)
const mcpPublicCors = cors({
  origin: "*",
  credentials: false,
  allowedHeaders: [
    "Content-Type",
    "Accept",
    "Authorization",
    "X-API-Key",
    "Mcp-Session-Id",
    "Mcp-Protocol-Version",
    "Last-Event-ID",
  ],
  exposedHeaders: ["WWW-Authenticate", "Mcp-Session-Id", "Mcp-Protocol-Version"],
});

app.use("/.well-known", mcpPublicCors, wellKnownRouter);
app.use("/oauth", mcpPublicCors, oauthProtocolRouter);
app.use("/mcp", mcpPublicCors, mcpRouter);
app.use("/mcp-readonly", mcpPublicCors, mcpReadonlyRouter);
app.use(
  "/",
  (req, res, next) => {
    if (!req.customDomain) return next();
    return mcpPublicCors(req, res, next);
  },
  mcpCustomDomainRootRouter,
);

// 5. Strict Allowlist CORS + Same-Origin CSRF Guard for Cookie-Authenticated Dashboard API (/api/v1/*)
const dashboardCors = cors({
  origin(requestOrigin, callback) {
    if (!requestOrigin) return callback(null, true);
    const allowed = getAllowedDashboardOrigins();
    if (allowed.has(requestOrigin.toLowerCase())) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  credentials: true,
});

const apiRouter = express.Router();
apiRouter.use(dashboardCors);
apiRouter.use(requireSameOriginForCookieMutations);
apiRouter.use("/health", healthRouter);
apiRouter.use("/auth", authRouter);
apiRouter.use("/oauth", oauthAdminRouter);
apiRouter.use("/api-keys", apiKeysRouter);
apiRouter.use("/providers", providersRouter);
apiRouter.use("/endpoints", endpointsRouter);
apiRouter.use("/servers", serversRouter);
apiRouter.use("/audit", auditRouter);
apiRouter.use("/events", eventsRouter);
apiRouter.use("/dashboard", dashboardRouter);
apiRouter.use("/metrics", metricsRouter);
apiRouter.use("/jobs", jobsRouter);
apiRouter.use("/tools", toolsRouter);

app.use(CONFIG.API_PREFIX, apiRouter);

if (CONFIG.ENABLE_SWAGGER) {
  app.use("/api", dashboardCors, openApiRouter);
}

// 6. Static Web UI Serving (Production)
const webDistCandidates = [
  process.env.WEB_DIST_DIR,
  path.resolve("./apps/web/dist"),
  path.resolve("../web/dist"),
  path.resolve("../../apps/web/dist"),
  path.resolve("./public"),
].filter((p): p is string => Boolean(p && fs.existsSync(p)));

if (webDistCandidates.length > 0) {
  const staticPath = webDistCandidates[0];
  app.use(express.static(staticPath));

  app.use((req, res, next) => {
    if (req.method !== "GET") return next();
    if (
      req.path === "/api" ||
      req.path.startsWith("/api/") ||
      req.path.startsWith("/.well-known/") ||
      req.path === "/mcp" ||
      req.path.startsWith("/mcp/") ||
      req.path === "/mcp-readonly"
    ) {
      return next();
    }
    const indexHtml = path.join(staticPath, "index.html");
    if (fs.existsSync(indexHtml)) {
      res.sendFile(indexHtml);
    } else {
      next();
    }
  });
}

// 7. 404 Handler for undefined API routes
app.use("/api", (req) => {
  throw new NotFoundError(
    `Endpoint ${req.method} ${req.originalUrl} not found`,
  );
});

// 8. Global Error Handler
app.use(errorHandler);

export default app;
