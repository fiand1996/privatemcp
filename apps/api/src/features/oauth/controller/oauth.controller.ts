import type { Request, Response, NextFunction } from "express";
import { CONFIG } from "../../../common/config/index.js";
import { AppError } from "../../../common/errors/index.js";
import { AuditService } from "../../audit/service/audit.service.js";
import { OAuthService } from "../service/oauth.service.js";
import {
  consentDecisionSchema,
  registerClientSchema,
  tokenRequestSchema,
} from "../dto/oauth.dto.js";

export class OAuthController {
  static protectedResource(req: Request, res: Response): void {
    res.json(OAuthService.getProtectedResourceMetadata(false, req.customDomain));
  }

  static protectedResourceReadonly(req: Request, res: Response): void {
    res.json(OAuthService.getProtectedResourceMetadata(true, req.customDomain));
  }

  static protectedResourceBySlug(
    req: Request,
    res: Response,
    next: NextFunction,
  ): void {
    try {
      if (req.customDomain) {
        res.json(
          OAuthService.getProtectedResourceMetadata(false, req.customDomain),
        );
        return;
      }
      res.json(
        OAuthService.getProtectedResourceMetadataBySlug(
          String(req.params.slug ?? ""),
        ),
      );
    } catch (err) {
      next(err);
    }
  }

  static authorizationServer(req: Request, res: Response): void {
    res.json(
      OAuthService.getAuthorizationServerMetadata(req.customDomain?.origin),
    );
  }

  static authorizationServerBySlug(
    req: Request,
    res: Response,
    next: NextFunction,
  ): void {
    try {
      if (req.customDomain) {
        res.json(
          OAuthService.getAuthorizationServerMetadata(req.customDomain.origin),
        );
        return;
      }
      res.json(
        OAuthService.getAuthorizationServerMetadataBySlug(
          String(req.params.slug ?? ""),
        ),
      );
    } catch (err) {
      next(err);
    }
  }

  static registerClient(req: Request, res: Response, next: NextFunction): void {
    try {
      const input = registerClientSchema.parse(req.body);
      res.status(201).json(OAuthService.registerClient(input));
    } catch (err) {
      next(err);
    }
  }

  static async authorize(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const { consentId } = await OAuthService.createConsentRequest({
        clientId: String(req.query.client_id ?? ""),
        redirectUri: String(req.query.redirect_uri ?? ""),
        responseType: String(req.query.response_type ?? ""),
        codeChallenge: String(req.query.code_challenge ?? ""),
        codeChallengeMethod: String(req.query.code_challenge_method ?? "S256"),
        scope: typeof req.query.scope === "string" ? req.query.scope : undefined,
        state: typeof req.query.state === "string" ? req.query.state : undefined,
        resource:
          typeof req.query.resource === "string"
            ? req.query.resource
            : undefined,
        customDomain: req.customDomain,
      });

      const consentUrl = req.customDomain
        ? `${CONFIG.PUBLIC_URL}/oauth/consent?id=${encodeURIComponent(consentId)}`
        : `/oauth/consent?id=${encodeURIComponent(consentId)}`;
      res.redirect(consentUrl);
    } catch (err) {
      next(err);
    }
  }

  static async token(req: Request, res: Response): Promise<void> {
    try {
      const body: Record<string, unknown> = { ...(req.body ?? {}) };
      const authHeader = req.headers.authorization;
      if (authHeader && authHeader.startsWith("Basic ")) {
        const decoded = Buffer.from(authHeader.slice(6).trim(), "base64").toString("utf8");
        const sep = decoded.indexOf(":");
        if (sep !== -1) {
          const basicId = decodeURIComponent(decoded.slice(0, sep));
          const basicSecret = decodeURIComponent(decoded.slice(sep + 1));
          if (!body.client_id) body.client_id = basicId;
          if (!body.client_secret) body.client_secret = basicSecret;
        }
      }

      const parsed = tokenRequestSchema.parse(body);
      const tokenResponse = await OAuthService.exchangeToken(
        parsed,
        req.customDomain,
      );
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Pragma", "no-cache");
      res.json(tokenResponse);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Token exchange failed";
      const oauthError =
        err instanceof AppError &&
        (err.code === "INVALID_CLIENT" ||
          err.code === "INVALID_REQUEST" ||
          err.code === "INVALID_TARGET" ||
          err.code === "INVALID_GRANT")
          ? err.code.toLowerCase()
          : "invalid_grant";
      res.status(400).json({
        error: oauthError,
        error_description: message,
      });
    }
  }

  static revoke(req: Request, res: Response): void {
    const token =
      typeof req.body?.token === "string" ? req.body.token : undefined;
    if (token) {
      OAuthService.revokeByRawToken(token);
    }
    res.status(200).json({ ok: true });
  }

  static getConsent(req: Request, res: Response, next: NextFunction): void {
    try {
      res.json(OAuthService.getConsentDetails(String(req.params.consentId)));
    } catch (err) {
      next(err);
    }
  }

  static submitConsent(req: Request, res: Response, next: NextFunction): void {
    try {
      const input = consentDecisionSchema.parse(req.body);
      res.json(OAuthService.handleConsentDecision(input, req.dashboardUser!));
    } catch (err) {
      next(err);
    }
  }

  static listClients(_req: Request, res: Response): void {
    res.json({ items: OAuthService.listClients() });
  }

  static deleteClient(req: Request, res: Response): void {
    const clientId = String(req.params.clientId);
    OAuthService.deleteClient(clientId);
    AuditService.recordAdminMutation({
      actor: req.dashboardUser,
      action: "oauth.client.deleted",
      targetType: "oauth_client",
      targetId: clientId,
    });
    res.json({ ok: true });
  }

  static listTokens(req: Request, res: Response): void {
    res.json({ items: OAuthService.listTokens(req.dashboardUser!) });
  }

  static revokeToken(req: Request, res: Response, next: NextFunction): void {
    try {
      OAuthService.revokeTokenById(
        String(req.params.tokenId),
        req.dashboardUser!,
      );
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  }
}
