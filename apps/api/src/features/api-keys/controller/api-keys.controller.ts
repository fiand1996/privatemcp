import type { Request, Response, NextFunction } from "express";
import { AuditService } from "../../audit/service/audit.service.js";
import { createApiKeySchema } from "../dto/api-keys.dto.js";
import { ApiKeysService } from "../service/api-keys.service.js";

export class ApiKeysController {
  static list(req: Request, res: Response, next: NextFunction): void {
    try {
      res.json({ items: ApiKeysService.list(req.dashboardUser!) });
    } catch (err) {
      next(err);
    }
  }

  static create(req: Request, res: Response, next: NextFunction): void {
    try {
      const input = createApiKeySchema.parse(req.body);
      const created = ApiKeysService.create(req.dashboardUser!, input);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "api_key.created",
        targetType: "api_key",
        targetId: created.apiKey.id,
        endpointSlug: created.apiKey.endpointSlug,
        details: {
          name: created.apiKey.name,
          keyPrefix: created.apiKey.keyPrefix,
          scopes: created.apiKey.scopes,
          allowedModules: created.apiKey.allowedModules,
          allowedServerIds: created.apiKey.allowedServerIds,
          readonlyOnly: created.apiKey.readonlyOnly,
        },
      });
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  }

  static revoke(req: Request, res: Response, next: NextFunction): void {
    try {
      const id = String(req.params.id);
      ApiKeysService.revoke(id, req.dashboardUser!);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "api_key.revoked",
        targetType: "api_key",
        targetId: id,
      });
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  }

  static remove(req: Request, res: Response, next: NextFunction): void {
    try {
      const id = String(req.params.id);
      ApiKeysService.remove(id, req.dashboardUser!);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "api_key.deleted",
        targetType: "api_key",
        targetId: id,
      });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  }
}
