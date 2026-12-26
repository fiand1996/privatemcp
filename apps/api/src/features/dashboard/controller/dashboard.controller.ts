import type { Request, Response } from "express";
import { DashboardService } from "../service/dashboard.service.js";

export class DashboardController {
  static summary(_req: Request, res: Response): void {
    res.json(DashboardService.getSummary());
  }

  static metricsSummary(_req: Request, res: Response): void {
    res.json(DashboardService.getMetricsSummary());
  }
}
