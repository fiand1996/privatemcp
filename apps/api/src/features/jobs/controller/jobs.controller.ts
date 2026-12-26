import type { Request, Response, NextFunction } from "express";
import { AuditService } from "../../audit/service/audit.service.js";
import { JobsService } from "../service/jobs.service.js";

export class JobsController {
  static list(req: Request, res: Response): void {
    res.json({ items: JobsService.listForDashboard(req.dashboardUser!) });
  }

  static getById(req: Request, res: Response, next: NextFunction): void {
    try {
      res.json({
        job: JobsService.getForDashboard(
          String(req.params.id),
          req.dashboardUser!,
        ),
      });
    } catch (err) {
      next(err);
    }
  }

  static cancel(req: Request, res: Response, next: NextFunction): void {
    try {
      const id = String(req.params.id);
      const job = JobsService.cancelForDashboard(id, req.dashboardUser!);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "job.cancelled",
        targetType: "job",
        targetId: id,
        providerId: "server-ops",
        serverId: job.serverId,
      });
      res.json({ job });
    } catch (err) {
      next(err);
    }
  }
}
