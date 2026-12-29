import type { NextFunction, Request, Response } from "express";
import { dashboardAnalyticsQuerySchema } from "../dto/dashboard.dto.js";
import { DashboardService } from "../service/dashboard.service.js";

export class DashboardController {
  static summary(req: Request, res: Response): void {
    res.json(DashboardService.getSummary(req.dashboardUser));
  }

  static analytics(req: Request, res: Response, next: NextFunction): void {
    try {
      const { range } = dashboardAnalyticsQuerySchema.parse(req.query);
      res.json(DashboardService.getAnalytics(range));
    } catch (err) {
      next(err);
    }
  }

  static runtime(req: Request, res: Response): void {
    res.json(DashboardService.getRuntime(req.dashboardUser!));
  }

  static metricsSummary(_req: Request, res: Response): void {
    res.json(DashboardService.getMetricsSummary());
  }
}
