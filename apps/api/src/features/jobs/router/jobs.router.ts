import { Router } from "express";
import { requireDashboardAuth } from "../../../common/middleware/auth.middleware.js";
import { JobsController } from "../controller/jobs.controller.js";

export const jobsRouter = Router();

jobsRouter.use(requireDashboardAuth);
jobsRouter.get("/", JobsController.list);
jobsRouter.get("/:id", JobsController.getById);
jobsRouter.post("/:id/cancel", JobsController.cancel);
