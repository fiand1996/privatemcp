import { Router } from "express";
import { UserRole } from "@repo/contracts";
import {
  requireDashboardAuth,
  requireRole,
} from "../../../common/middleware/auth.middleware.js";
import { ServersController } from "../controller/servers.controller.js";

export const serversRouter = Router();

serversRouter.use(requireDashboardAuth);
serversRouter.get("/", ServersController.list);
serversRouter.get("/:id", ServersController.getById);
serversRouter.post("/", requireRole([UserRole.ADMIN]), ServersController.create);
serversRouter.patch(
  "/:id",
  requireRole([UserRole.ADMIN]),
  ServersController.update,
);
serversRouter.delete(
  "/:id",
  requireRole([UserRole.ADMIN]),
  ServersController.remove,
);
serversRouter.post(
  "/:id/test",
  requireRole([UserRole.ADMIN, UserRole.OPERATOR]),
  ServersController.test,
);
