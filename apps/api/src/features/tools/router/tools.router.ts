import { Router } from "express";
import { UserRole } from "@repo/contracts";
import {
  requireDashboardAuth,
  requireRole,
} from "../../../common/middleware/auth.middleware.js";
import { ToolsController } from "../controller/tools.controller.js";

export const toolsRouter = Router();

toolsRouter.use(requireDashboardAuth);
toolsRouter.post(
  "/test",
  requireRole([UserRole.ADMIN, UserRole.OPERATOR]),
  ToolsController.testTool,
);
