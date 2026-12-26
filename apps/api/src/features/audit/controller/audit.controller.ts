import type { Request, Response, NextFunction } from "express";
import { auditExportSchema, auditQuerySchema } from "../dto/audit.dto.js";
import { AuditService } from "../service/audit.service.js";

export class AuditController {
  static list(req: Request, res: Response, next: NextFunction): void {
    try {
      const query = auditQuerySchema.parse(req.query);
      res.json(AuditService.list(query));
    } catch (err) {
      next(err);
    }
  }

  static stats(_req: Request, res: Response): void {
    res.json(AuditService.stats());
  }

  static exportLogs(req: Request, res: Response, next: NextFunction): void {
    try {
      const query = auditExportSchema.parse(req.query);
      const { contentType, filename, body } = AuditService.exportLogs(query);
      res.setHeader("Content-Type", contentType);
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${filename}"`,
      );
      res.send(body);
    } catch (err) {
      next(err);
    }
  }
}
