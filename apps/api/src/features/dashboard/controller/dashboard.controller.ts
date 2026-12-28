import type { Request, Response } from "express";
import { DashboardService } from "../service/dashboard.service.js";

export class DashboardController {
  static summary(req: Request, res: Response): void {
    res.json(DashboardService.getSummary(req.dashboardUser));
  }

  static metricsSummary(_req: Request, res: Response): void {
    res.json(DashboardService.getMetricsSummary());
  }
}
