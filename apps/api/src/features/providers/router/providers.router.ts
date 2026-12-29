import { Router } from "express";
import { UserRole } from "@repo/contracts";
import {
  requireDashboardAuth,
  requireRole,
} from "../../../common/middleware/auth.middleware.js";
import { ProvidersController } from "../controller/providers.controller.js";

export const providersRouter = Router();

// Browser redirect callback authenticated via single-use cryptographic state token
providersRouter.get("/oauth/callback", ProvidersController.oauthCallback);

providersRouter.use(requireDashboardAuth);
providersRouter.get("/", ProvidersController.list);
providersRouter.get("/:id", ProvidersController.getById);
providersRouter.post(
  "/",
  requireRole([UserRole.ADMIN]),
  ProvidersController.create,
);
providersRouter.patch(
  "/:id",
  requireRole([UserRole.ADMIN]),
  ProvidersController.update,
);
providersRouter.delete(
  "/:id",
  requireRole([UserRole.ADMIN]),
  ProvidersController.remove,
);
providersRouter.post(
  "/:id/sync",
  requireRole([UserRole.ADMIN, UserRole.OPERATOR]),
  ProvidersController.sync,
);
providersRouter.patch(
  "/:id/tools",
  requireRole([UserRole.ADMIN]),
  ProvidersController.updateTools,
);
providersRouter.post(
  "/:id/tools/approve",
  requireRole([UserRole.ADMIN]),
  ProvidersController.approveTools,
);
providersRouter.post(
  "/:id/oauth/authorize",
  requireRole([UserRole.ADMIN]),
  ProvidersController.authorizeOAuth,
);
providersRouter.post(
  "/:id/oauth/disconnect",
  requireRole([UserRole.ADMIN]),
  ProvidersController.disconnectOAuth,
);
providersRouter.post(
  "/:id/pool/evict",
  requireRole([UserRole.ADMIN, UserRole.OPERATOR]),
  ProvidersController.evictPool,
);
