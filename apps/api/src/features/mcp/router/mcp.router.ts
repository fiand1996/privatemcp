import { Router, type Request } from "express";
import { AuditAuthType, AuditStatus, McpAuthType } from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import {
  createMcpAuthMiddleware,
  createScopedMcpAuthMiddleware,
} from "../../../common/middleware/auth.middleware.js";
import { createRateLimiter } from "../../../common/middleware/rate-limit.middleware.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { McpController } from "../controller/mcp.controller.js";

function buildMcpRateLimiter(defaultSlug: string) {
  return createRateLimiter({
    windowMs: 60_000,
    maxRequests: CONFIG.MCP.RATE_LIMIT_PER_MIN,
    keyPrefix: "mcp_rpc",
    keyGenerator: (req: Request) => {
      const tokenId = req.mcpToken?.tokenId || req.ip || "anonymous";
      const slug = req.mcpEndpoint?.slug || defaultSlug;
      return `${tokenId}:${slug}`;
    },
    onLimitExceeded: (req: Request) => {
      const token = req.mcpToken;
      const slug = req.mcpEndpoint?.slug || defaultSlug;
      AuditService.recordAuthEvent({
        action: "mcp.rate_limited",
        authType:
          token?.authType === McpAuthType.API_KEY
            ? AuditAuthType.API_KEY
            : token?.authType === McpAuthType.OAUTH
              ? AuditAuthType.OAUTH
              : AuditAuthType.ANONYMOUS,
        status: AuditStatus.DENIED,
        userId: token?.userId,
        userName: token?.userName,
        clientId: token?.clientId,
        clientName: token?.clientName,
        tokenId: token?.tokenId,
        endpointSlug: slug,
        targetType: "endpoint",
        targetId:
          slug === "mcp" || slug === "mcp-readonly" ? `/${slug}` : `/mcp/${slug}`,
        details: { limitPerMin: CONFIG.MCP.RATE_LIMIT_PER_MIN },
        errorMessage: "MCP per-credential rate limit exceeded",
      });
    },
  });
}

function buildPreAuthIpLimiter() {
  return createRateLimiter({
    windowMs: 60_000,
    maxRequests: Math.max(CONFIG.MCP.RATE_LIMIT_PER_MIN * 3, 300),
    keyPrefix: "mcp_ip_preauth",
  });
}

function buildDefaultMcpRouter(): Router {
  const router = Router();
  const preAuthIpLimiter = buildPreAuthIpLimiter();
  const defaultAuth = createMcpAuthMiddleware(false);
  const defaultLimiter = buildMcpRateLimiter("mcp");
  const defaultHandler = McpController.createHandler(false);

  router.post("/", preAuthIpLimiter, defaultAuth, defaultLimiter, defaultHandler);
  router.get("/", preAuthIpLimiter, defaultAuth, defaultLimiter, defaultHandler);
  router.delete("/", preAuthIpLimiter, defaultAuth, defaultLimiter, defaultHandler);

  const scopedAuth = createScopedMcpAuthMiddleware();
  const scopedLimiter = buildMcpRateLimiter("scoped");
  const scopedHandler = McpController.createHandler(false);

  router.post("/:slug", preAuthIpLimiter, scopedAuth, scopedLimiter, scopedHandler);
  router.get("/:slug", preAuthIpLimiter, scopedAuth, scopedLimiter, scopedHandler);
  router.delete("/:slug", preAuthIpLimiter, scopedAuth, scopedLimiter, scopedHandler);

  return router;
}

function buildReadonlyMcpRouter(): Router {
  const router = Router();
  const preAuthIpLimiter = buildPreAuthIpLimiter();
  const auth = createMcpAuthMiddleware(true);
  const limiter = buildMcpRateLimiter("mcp-readonly");
  const handler = McpController.createHandler(true);
  router.post("/", preAuthIpLimiter, auth, limiter, handler);
  router.get("/", preAuthIpLimiter, auth, limiter, handler);
  router.delete("/", preAuthIpLimiter, auth, limiter, handler);
  return router;
}

function buildCustomDomainRootRouter(): Router {
  const router = Router();
  const preAuthIpLimiter = buildPreAuthIpLimiter();
  const auth = createMcpAuthMiddleware(false);
  const limiter = buildMcpRateLimiter("custom-domain");
  const handler = McpController.createHandler(false);

  router.use((req, _res, next) => {
    if (!req.customDomain) {
      next("router");
      return;
    }
    next();
  });

  router.post("/", preAuthIpLimiter, auth, limiter, handler);
  router.get("/", preAuthIpLimiter, auth, limiter, handler);
  router.delete("/", preAuthIpLimiter, auth, limiter, handler);

  return router;
}

export const mcpRouter = buildDefaultMcpRouter();
export const mcpReadonlyRouter = buildReadonlyMcpRouter();
export const mcpCustomDomainRootRouter = buildCustomDomainRootRouter();
