import { Router } from "express";
import { requireDashboardAuth } from "../../../common/middleware/auth.middleware.js";
import { sseManager } from "../../../common/sse/sse-manager.js";

export const eventsRouter = Router();

eventsRouter.get("/stream", requireDashboardAuth, (req, res) => {
  sseManager.addClient(req.dashboardUser!.id, req.dashboardUser!.role, res);
});
