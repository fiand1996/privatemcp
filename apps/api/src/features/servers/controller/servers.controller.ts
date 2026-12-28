import type { Request, Response, NextFunction } from "express";
import { AuditService } from "../../audit/service/audit.service.js";
import { createServerSchema, updateServerSchema } from "../dto/servers.dto.js";
import { ServersService } from "../service/servers.service.js";

export class ServersController {
  static list(_req: Request, res: Response): void {
    res.json({ items: ServersService.list() });
  }

  static getById(req: Request, res: Response, next: NextFunction): void {
    try {
      res.json({ server: ServersService.getById(String(req.params.id)) });
    } catch (err) {
      next(err);
    }
  }

  static create(req: Request, res: Response, next: NextFunction): void {
    try {
      const dto = createServerSchema.parse(req.body);
      const created = ServersService.create(dto);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "server.created",
        targetType: "server",
        targetId: created.id,
        providerId: "server-ops",
        serverId: created.id,
        serverName: created.name,
        details: {
          name: created.name,
          driver: created.driver,
          host: created.host,
          port: created.port,
          username: created.username,
        },
      });
      res.status(201).json({ server: created });
    } catch (err) {
      next(err);
    }
  }

  static update(req: Request, res: Response, next: NextFunction): void {
    try {
      const dto = updateServerSchema.parse(req.body);
      const updated = ServersService.update(String(req.params.id), dto);
      const isGuardrailChange =
        dto.guardrailsEnabled !== undefined ||
        dto.allowedPaths !== undefined ||
        dto.blockedPaths !== undefined ||
        dto.blockedCommands !== undefined;
      const auditDetails: Record<string, unknown> = {};
      if (dto.name !== undefined) auditDetails.name = dto.name;
      if (dto.description !== undefined)
        auditDetails.description = dto.description;
      if (dto.host !== undefined) auditDetails.host = dto.host;
      if (dto.port !== undefined) auditDetails.port = dto.port;
      if (dto.username !== undefined) auditDetails.username = dto.username;
      if (dto.authType !== undefined) auditDetails.authType = dto.authType;
      if (dto.hostKeyFingerprint !== undefined)
        auditDetails.hostKeyFingerprint = dto.hostKeyFingerprint;
      if (dto.guardrailsEnabled !== undefined)
        auditDetails.guardrailsEnabled = dto.guardrailsEnabled;
      if (dto.allowedPaths !== undefined)
        auditDetails.allowedPaths = dto.allowedPaths;
      if (dto.blockedPaths !== undefined)
        auditDetails.blockedPaths = dto.blockedPaths;
      if (dto.blockedCommands !== undefined)
        auditDetails.blockedCommands = dto.blockedCommands;
      if (dto.tags !== undefined) auditDetails.tags = dto.tags;
      if (dto.enabled !== undefined) auditDetails.enabled = dto.enabled;
      if (dto.credential !== undefined) auditDetails.credentialUpdated = true;
      if (dto.passphrase !== undefined) auditDetails.passphraseUpdated = true;

      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: isGuardrailChange
          ? "server.guardrails.updated"
          : "server.updated",
        targetType: "server",
        targetId: updated.id,
        providerId: "server-ops",
        serverId: updated.id,
        serverName: updated.name,
        details: auditDetails,
      });
      res.json({ server: updated });
    } catch (err) {
      next(err);
    }
  }

  static remove(req: Request, res: Response, next: NextFunction): void {
    try {
      const id = String(req.params.id);
      ServersService.remove(id);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "server.deleted",
        targetType: "server",
        targetId: id,
        providerId: "server-ops",
        serverId: id,
      });
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  }

  static async test(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      res.json(await ServersService.testConnection(String(req.params.id)));
    } catch (err) {
      next(err);
    }
  }
}
