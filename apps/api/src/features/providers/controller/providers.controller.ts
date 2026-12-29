import type { Request, Response, NextFunction } from "express";
import { AuditStatus } from "@repo/contracts";
import { CONFIG } from "../../../common/config/index.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { McpService } from "../../mcp/service/mcp.service.js";
import {
  approveProviderToolsSchema,
  createUpstreamProviderSchema,
  updateProviderToolPoliciesSchema,
  updateUpstreamProviderSchema,
} from "../dto/providers.dto.js";
import { ProvidersService } from "../service/providers.service.js";
import { UpstreamOAuthService } from "../service/upstream-oauth.service.js";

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
          authType: created.authType,
          allowPrivateNetwork: created.allowPrivateNetwork,
          autoEnableNewTools: created.autoEnableNewTools,
          ...(input.oauth
            ? {
                oauthClientId: input.oauth.clientId ?? null,
                oauthIssuerUrl: input.oauth.issuerUrl ?? null,
                oauthAuthorizationUrl: input.oauth.authorizationUrl ?? null,
                oauthTokenUrl: input.oauth.tokenUrl ?? null,
                oauthRegistrationUrl: input.oauth.registrationUrl ?? null,
                oauthScopes: input.oauth.scopes ?? null,
                oauthAudience: input.oauth.audience ?? null,
                oauthClientSecretConfigured: Boolean(input.oauth.clientSecret),
              }
            : {}),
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
      const auditDetails: Record<string, unknown> = {};
      if (input.name !== undefined) auditDetails.name = input.name;
      if (input.description !== undefined)
        auditDetails.description = input.description;
      if (input.transport !== undefined)
        auditDetails.transport = input.transport;
      if (input.enabled !== undefined) auditDetails.enabled = input.enabled;
      if (input.url !== undefined) auditDetails.url = input.url;
      if (input.authType !== undefined) auditDetails.authType = input.authType;
      if (input.authHeaderName !== undefined)
        auditDetails.authHeaderName = input.authHeaderName;
      if (input.clearSecretConfig !== undefined)
        auditDetails.clearSecretConfig = input.clearSecretConfig;
      if (input.allowPrivateNetwork !== undefined)
        auditDetails.allowPrivateNetwork = input.allowPrivateNetwork;
      if (input.timeoutMs !== undefined)
        auditDetails.timeoutMs = input.timeoutMs;
      if (input.command !== undefined) auditDetails.command = input.command;
      if (input.args !== undefined) auditDetails.argsCount = input.args.length;
      if (input.cwd !== undefined) auditDetails.cwd = input.cwd;
      if (input.clearEnv !== undefined) auditDetails.clearEnv = input.clearEnv;
      if (input.idleTimeoutMs !== undefined)
        auditDetails.idleTimeoutMs = input.idleTimeoutMs;
      if (input.prefixMode !== undefined)
        auditDetails.prefixMode = input.prefixMode;
      if (input.toolPrefix !== undefined)
        auditDetails.toolPrefix = input.toolPrefix;
      if (input.autoEnableNewTools !== undefined)
        auditDetails.autoEnableNewTools = input.autoEnableNewTools;
      if (input.authSecret !== undefined)
        auditDetails.authSecretUpdated = true;
      if (input.customHeaders !== undefined)
        auditDetails.customHeaderKeys = Object.keys(input.customHeaders);
      if (input.env !== undefined)
        auditDetails.envKeys = Object.keys(input.env);
      if (input.oauth !== undefined) {
        if (input.oauth.clientId !== undefined)
          auditDetails.oauthClientId = input.oauth.clientId;
        if (input.oauth.issuerUrl !== undefined)
          auditDetails.oauthIssuerUrl = input.oauth.issuerUrl;
        if (input.oauth.authorizationUrl !== undefined)
          auditDetails.oauthAuthorizationUrl = input.oauth.authorizationUrl;
        if (input.oauth.tokenUrl !== undefined)
          auditDetails.oauthTokenUrl = input.oauth.tokenUrl;
        if (input.oauth.registrationUrl !== undefined)
          auditDetails.oauthRegistrationUrl = input.oauth.registrationUrl;
        if (input.oauth.scopes !== undefined)
          auditDetails.oauthScopes = input.oauth.scopes;
        if (input.oauth.audience !== undefined)
          auditDetails.oauthAudience = input.oauth.audience;
        if (input.oauth.clientSecret)
          auditDetails.oauthClientSecretUpdated = true;
        if (input.oauth.clearClientSecret)
          auditDetails.oauthClientSecretCleared = true;
      }

      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.updated",
        targetType: "provider",
        targetId: updated.id,
        providerId: updated.slug,
        details: auditDetails,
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
      const result = await ProvidersService.syncTools(id, req.dashboardUser);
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
          newToolCount: result.newToolCount,
          driftedCount: result.driftedTools.length,
          removedToolCount: result.removedToolCount,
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

  static approveTools(req: Request, res: Response, next: NextFunction): void {
    try {
      const input = approveProviderToolsSchema.parse(req.body);
      const result = ProvidersService.approveTools(
        String(req.params.id),
        input,
      );
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.tools.approved",
        targetType: "provider",
        targetId: result.provider.id,
        providerId: result.provider.slug,
        details: {
          approvedTools: result.approvedTools,
          approvedCount: result.approvedTools.length,
          approveAll: Boolean(input.approveAll),
          enable: input.enable,
        },
      });
      res.json(result.provider);
    } catch (err) {
      next(err);
    }
  }

  static async authorizeOAuth(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const id = String(req.params.id);
      const result = await UpstreamOAuthService.startAuthorization(
        id,
        req.dashboardUser!,
      );
      res.json(result);
    } catch (err) {
      next(err);
    }
  }

  static async oauthCallback(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      res.setHeader("Cache-Control", "no-store");
      const { redirectTo } = await UpstreamOAuthService.handleCallback({
        state:
          typeof req.query.state === "string" ? req.query.state : undefined,
        code: typeof req.query.code === "string" ? req.query.code : undefined,
        error:
          typeof req.query.error === "string" ? req.query.error : undefined,
        errorDescription:
          typeof req.query.error_description === "string"
            ? req.query.error_description
            : undefined,
      });
      res.redirect(302, redirectTo);
    } catch (err) {
      next(err);
    }
  }

  static async disconnectOAuth(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const id = String(req.params.id);
      await UpstreamOAuthService.disconnect(id, req.dashboardUser);
      res.json(ProvidersService.getDetail(id));
    } catch (err) {
      next(err);
    }
  }

  static async evictPool(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const id = String(req.params.id);
      const result = await ProvidersService.evictPool(id);
      AuditService.recordAdminMutation({
        actor: req.dashboardUser,
        action: "provider.pool.evicted",
        targetType: "provider",
        targetId: result.providerId,
        providerId: result.providerSlug,
        details: { evicted: result.evicted },
      });
      res.json(result);
    } catch (err) {
      next(err);
    }
  }
}
