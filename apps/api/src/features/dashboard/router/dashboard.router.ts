import { Router } from "express";
import {
  requireDashboardAuth,
  requireMetricsAuth,
} from "../../../common/middleware/auth.middleware.js";
import { createRateLimiter } from "../../../common/middleware/rate-limit.middleware.js";
import { DashboardController } from "../controller/dashboard.controller.js";

export const dashboardRouter = Router();

dashboardRouter.use(requireDashboardAuth);
dashboardRouter.get("/summary", DashboardController.summary);
dashboardRouter.get("/analytics", DashboardController.analytics);
dashboardRouter.get("/runtime", DashboardController.runtime);

const metricsLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 60,
  keyPrefix: "metrics",
});

export const metricsRouter = Router();
metricsRouter.get(
  "/summary",
  metricsLimiter,
  requireMetricsAuth,
  DashboardController.metricsSummary,
);
