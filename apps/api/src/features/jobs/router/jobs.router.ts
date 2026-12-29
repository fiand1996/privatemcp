import { Router } from "express";
import { UserRole } from "@repo/contracts";
import {
  requireDashboardAuth,
  requireRole,
} from "../../../common/middleware/auth.middleware.js";
import { JobsController } from "../controller/jobs.controller.js";

export const jobsRouter = Router();

jobsRouter.use(requireDashboardAuth);
jobsRouter.get("/", JobsController.list);
jobsRouter.get("/:id", JobsController.getById);
jobsRouter.post(
  "/:id/cancel",
  requireRole([UserRole.ADMIN, UserRole.OPERATOR]),
  JobsController.cancel,
);
