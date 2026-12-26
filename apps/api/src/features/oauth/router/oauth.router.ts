import { Router } from "express";
import { UserRole } from "@repo/contracts";
import {
  requireDashboardAuth,
  requireRole,
} from "../../../common/middleware/auth.middleware.js";
import { createRateLimiter } from "../../../common/middleware/rate-limit.middleware.js";
import { OAuthController } from "../controller/oauth.controller.js";

const dcrLimiter = createRateLimiter({
  windowMs: 15 * 60_000,
  maxRequests: 30,
  keyPrefix: "oauth_dcr",
});

const oauthFlowLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 60,
  keyPrefix: "oauth_flow",
});

export const wellKnownRouter = Router();
wellKnownRouter.get("/oauth-protected-resource", OAuthController.protectedResource);
wellKnownRouter.get("/oauth-protected-resource/mcp", OAuthController.protectedResource);
wellKnownRouter.get(
  "/oauth-protected-resource/mcp-readonly",
  OAuthController.protectedResourceReadonly,
);
wellKnownRouter.get(
  "/oauth-protected-resource/mcp/:slug",
  OAuthController.protectedResourceBySlug,
);
wellKnownRouter.get(
  "/oauth-authorization-server",
  OAuthController.authorizationServer,
);
wellKnownRouter.get(
  "/oauth-authorization-server/mcp",
  OAuthController.authorizationServer,
);
wellKnownRouter.get(
  "/oauth-authorization-server/mcp-readonly",
  OAuthController.authorizationServer,
);
wellKnownRouter.get(
  "/oauth-authorization-server/mcp/:slug",
  OAuthController.authorizationServerBySlug,
);
wellKnownRouter.get(
  "/openid-configuration",
  OAuthController.authorizationServer,
);

export const oauthProtocolRouter = Router();
oauthProtocolRouter.post("/register", dcrLimiter, OAuthController.registerClient);
oauthProtocolRouter.get("/authorize", oauthFlowLimiter, OAuthController.authorize);
oauthProtocolRouter.post("/token", oauthFlowLimiter, OAuthController.token);
oauthProtocolRouter.post("/revoke", oauthFlowLimiter, OAuthController.revoke);

export const oauthAdminRouter = Router();
oauthAdminRouter.use(requireDashboardAuth);
oauthAdminRouter.get("/consent/:consentId", OAuthController.getConsent);
oauthAdminRouter.post("/consent/decision", OAuthController.submitConsent);
oauthAdminRouter.get("/clients", OAuthController.listClients);
oauthAdminRouter.delete(
  "/clients/:clientId",
  requireRole([UserRole.ADMIN]),
  OAuthController.deleteClient,
);
oauthAdminRouter.get("/tokens", OAuthController.listTokens);
oauthAdminRouter.post("/tokens/:tokenId/revoke", OAuthController.revokeToken);
