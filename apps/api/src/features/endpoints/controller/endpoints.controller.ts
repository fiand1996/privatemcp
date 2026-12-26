import type { Request, Response, NextFunction } from "express";
import { AuditService } from "../../audit/service/audit.service.js";
import {
  createEndpointSchema,
  updateEndpointSchema,
} from "../dto/endpoints.dto.js";
import { EndpointsService } from "../service/endpoints.service.js";

export class EndpointsController {
  static list(_req: Request, res: Response): void {
    res.json(EndpointsService.list());
  }

  static getById(req: Request, res: Response, next: NextFunction): void {
    try {
      res.json(EndpointsService.getById(String(req.params.id)));
    } catch (err) {
      next(err);
    }
  }

  static create(req: Request, res: Response, next: NextFunction): void {
    try {
      const dto = createEndpointSchema.parse(req.body);
      const created = EndpointsService.create(dto);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "endpoint.created",
        targetType: "endpoint",
        targetId: created.id,
        endpointSlug: created.slug,
        details: {
          slug: created.slug,
          name: created.name,
          readonlyOnly: created.readonlyOnly,
          providerIds: created.providerIds,
          toolFilterMode: created.toolFilterMode,
          toolListCount: created.toolList.length,
          customDomains: created.customDomains,
        },
      });
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  }

  static update(req: Request, res: Response, next: NextFunction): void {
    try {
      const dto = updateEndpointSchema.parse(req.body);
      const updated = EndpointsService.update(String(req.params.id), dto);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "endpoint.updated",
        targetType: "endpoint",
        targetId: updated.id,
        endpointSlug: updated.slug,
        details: dto as Record<string, unknown>,
      });
      res.json(updated);
    } catch (err) {
      next(err);
    }
  }

  static remove(req: Request, res: Response, next: NextFunction): void {
    try {
      const id = String(req.params.id);
      EndpointsService.remove(id);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "endpoint.deleted",
        targetType: "endpoint",
        targetId: id,
      });
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  }
}
