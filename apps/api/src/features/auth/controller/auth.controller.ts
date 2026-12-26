import type { Request, Response, NextFunction } from "express";
import { AuditAuthType, AuditStatus } from "@repo/contracts";
import { AuditService } from "../../audit/service/audit.service.js";
import { AuthService } from "../service/auth.service.js";
import {
  changePasswordSchema,
  passwordLoginSchema,
  setupAdminSchema,
} from "../dto/auth.dto.js";
import { CONFIG } from "../../../common/config/index.js";

const OIDC_TX_COOKIE = "privatemcp_oidc_tx";

function baseCookieOptions() {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    secure: CONFIG.PUBLIC_URL.startsWith("https://"),
    path: "/",
  };
}

function setSessionCookie(res: Response, token: string): void {
  res.cookie(CONFIG.SESSION_COOKIE_NAME, token, {
    ...baseCookieOptions(),
    maxAge: CONFIG.SESSION_TTL_SECONDS * 1000,
  });
}

export class AuthController {
  static getConfig(_req: Request, res: Response): void {
    res.json(AuthService.getConfigInfo());
  }

  static setupAdmin(req: Request, res: Response, next: NextFunction): void {
    try {
      const parsed = setupAdminSchema.parse(req.body ?? {});
      const user = AuthService.setupInitialAdmin(parsed);
      const token = AuthService.signSessionToken(user);
      setSessionCookie(res, token);

      AuditService.recordAuthEvent({
        action: "auth.setup.admin",
        authType: AuditAuthType.SESSION,
        status: AuditStatus.SUCCESS,
        userId: user.id,
        userName: user.name,
        clientId: "dashboard",
        clientName: "Web Dashboard",
        targetType: "user",
        targetId: user.id,
        details: { username: user.username, email: user.email, role: user.role },
      });

      res.status(201).json({ user, token });
    } catch (err) {
      next(err);
    }
  }

  static passwordLogin(req: Request, res: Response, next: NextFunction): void {
    const rawIdentifier =
      typeof req.body?.identifier === "string"
        ? req.body.identifier.trim().toLowerCase().slice(0, 128)
        : undefined;
    try {
      const parsed = passwordLoginSchema.parse(req.body ?? {});
      const user = AuthService.loginWithPassword(parsed);
      const token = AuthService.signSessionToken(user);
      setSessionCookie(res, token);

      AuditService.recordAuthEvent({
        action: "auth.login.password",
        authType: AuditAuthType.SESSION,
        status: AuditStatus.SUCCESS,
        userId: user.id,
        userName: user.name,
        clientId: "dashboard",
        clientName: "Web Dashboard",
        targetType: "session",
        targetId: user.id,
        details: { username: user.username, email: user.email, role: user.role },
      });

      res.json({ user, token });
    } catch (err) {
      AuditService.recordAuthEvent({
        action: "auth.login.failed",
        authType: AuditAuthType.ANONYMOUS,
        status: AuditStatus.DENIED,
        clientId: "dashboard",
        clientName: "Web Dashboard",
        targetType: "session",
        targetId: rawIdentifier ?? null,
        details: { identifier: rawIdentifier ?? "unknown" },
        errorMessage:
          err instanceof Error ? err.message : "Password authentication failed",
      });
      next(err);
    }
  }

  static changePassword(
    req: Request,
    res: Response,
    next: NextFunction,
  ): void {
    try {
      const parsed = changePasswordSchema.parse(req.body ?? {});
      const user = AuthService.changePassword(req.dashboardUser!.id, parsed);
      const freshToken = AuthService.signSessionToken(user);
      setSessionCookie(res, freshToken);

      AuditService.recordAuthEvent({
        action: "auth.password.changed",
        authType: AuditAuthType.SESSION,
        status: AuditStatus.SUCCESS,
        userId: user.id,
        userName: user.name,
        clientId: "dashboard",
        clientName: "Web Dashboard",
        targetType: "user",
        targetId: user.id,
        details: { username: user.username },
      });

      res.json({ user, token: freshToken });
    } catch (err) {
      next(err);
    }
  }

  static async oidcLogin(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const returnTo =
        typeof req.query.returnTo === "string"
          ? req.query.returnTo
          : "/dashboard";
      const { authorizationUrl, txToken } =
        await AuthService.startOidcLogin(returnTo);

      res.cookie(OIDC_TX_COOKIE, txToken, {
        ...baseCookieOptions(),
        maxAge: 10 * 60 * 1000,
      });

      res.redirect(authorizationUrl);
    } catch (err) {
      next(err);
    }
  }

  static async oidcCallback(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const txToken = req.cookies?.[OIDC_TX_COOKIE] as string | undefined;
      if (!txToken) {
        res.redirect("/login?error=oidc_session_missing");
        return;
      }

      const currentUrl = new URL(req.originalUrl, CONFIG.PUBLIC_URL);
      const { user, returnTo } = await AuthService.completeOidcCallback(
        currentUrl,
        txToken,
      );

      const sessionToken = AuthService.signSessionToken(user);
      res.clearCookie(OIDC_TX_COOKIE, baseCookieOptions());
      setSessionCookie(res, sessionToken);

      AuditService.recordAuthEvent({
        action: "auth.login.oidc",
        authType: AuditAuthType.SESSION,
        status: AuditStatus.SUCCESS,
        userId: user.id,
        userName: user.name,
        clientId: "dashboard",
        clientName: "Web Dashboard",
        targetType: "session",
        targetId: user.id,
        details: { email: user.email, role: user.role, provider: user.provider },
      });

      res.redirect(returnTo);
    } catch (err) {
      next(err);
    }
  }

  static me(req: Request, res: Response): void {
    res.json({ user: req.dashboardUser });
  }

  static logout(req: Request, res: Response): void {
    const cookieToken = req.cookies?.[CONFIG.SESSION_COOKIE_NAME] as
      | string
      | undefined;
    const authHeader = req.headers.authorization;
    const bearerToken =
      authHeader && authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : undefined;
    const rawToken = cookieToken || bearerToken;
    if (rawToken) {
      try {
        const payload = AuthService.verifySessionToken(rawToken);
        AuthService.revokeUserSessions(payload.userId);
        AuditService.recordAuthEvent({
          action: "auth.logout",
          authType: AuditAuthType.SESSION,
          status: AuditStatus.SUCCESS,
          userId: payload.userId,
          clientId: "dashboard",
          clientName: "Web Dashboard",
          targetType: "session",
          targetId: payload.userId,
        });
      } catch {
        // ignore invalid cookie on logout
      }
    }
    res.clearCookie(CONFIG.SESSION_COOKIE_NAME, baseCookieOptions());
    res.json({ ok: true });
  }
}
