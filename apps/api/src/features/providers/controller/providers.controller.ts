import type { Request, Response, NextFunction } from "express";
import { AuditStatus } from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import {
  createUpstreamProviderSchema,
  updateProviderToolPoliciesSchema,
  updateUpstreamProviderSchema,
} from "../dto/providers.dto.js";
import { ProvidersService } from "../service/providers.service.js";

export class ProvidersController {
  static list(_req: Request, res: Response, next: NextFunction): void {
    try {
      res.json({
        items: ProvidersService.list(),
        builtinModules: McpService.listBuiltinModules(),
        stdioEnabled: CONFIG.ENABLE_STDIO_PROVIDERS,
      });
    } catch (err) {
      next(err);
    }
  }

  static getById(req: Request, res: Response, next: NextFunction): void {
    try {
      res.json(ProvidersService.getDetail(String(req.params.id)));
    } catch (err) {
      next(err);
    }
  }

  static async create(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const input = createUpstreamProviderSchema.parse(req.body);
      const created = await ProvidersService.create(input);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.created",
        targetType: "provider",
        targetId: created.id,
        providerId: created.slug,
        details: {
          slug: created.slug,
          name: created.name,
          transport: created.transport,
          url: created.url,
          command: created.command,
          allowPrivateNetwork: created.allowPrivateNetwork,
        },
      });
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  }

  static async update(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const input = updateUpstreamProviderSchema.parse(req.body);
      const updated = await ProvidersService.update(
        String(req.params.id),
        input,
      );
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.updated",
        targetType: "provider",
        targetId: updated.id,
        providerId: updated.slug,
        details: input as Record<string, unknown>,
      });
      res.json(updated);
    } catch (err) {
      next(err);
    }
  }

  static async remove(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const id = String(req.params.id);
      await ProvidersService.remove(id);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.deleted",
        targetType: "provider",
        targetId: id,
      });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  }

  static async sync(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const id = String(req.params.id);
      const result = await ProvidersService.syncTools(id);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.synced",
        targetType: "provider",
        targetId: id,
        providerId: result.provider.slug,
        status: result.ok ? AuditStatus.SUCCESS : AuditStatus.ERROR,
        errorMessage: result.ok
          ? null
          : (result.error ?? "Upstream provider sync failed"),
        durationMs: result.latencyMs,
        details: {
          ok: result.ok,
          discoveredCount: result.discoveredCount,
          latencyMs: result.latencyMs,
          error: result.error,
        },
      });
      res.json(result);
    } catch (err) {
      next(err);
    }
  }

  static updateTools(req: Request, res: Response, next: NextFunction): void {
    try {
      const input = updateProviderToolPoliciesSchema.parse(req.body);
      const updated = ProvidersService.updateToolPolicies(
        String(req.params.id),
        input,
      );
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.policies.updated",
        targetType: "provider",
        targetId: updated.id,
        providerId: updated.slug,
        details: { updatedToolCount: Object.keys(input.policies).length },
      });
      res.json(updated);
    } catch (err) {
      next(err);
    }
  }
}
