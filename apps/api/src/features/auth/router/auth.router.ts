import { Router } from "express";
import { requireDashboardAuth } from "../../../common/middleware/auth.middleware.js";
import { createRateLimiter } from "../../../common/middleware/rate-limit.middleware.js";
import { AuthController } from "../controller/auth.controller.js";

const authLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 30,
  keyPrefix: "auth",
});

const passwordLoginLimiter = createRateLimiter({
  windowMs: 15 * 60_000,
  maxRequests: 15,
  keyPrefix: "auth_password",
});

export const authRouter = Router();

authRouter.get("/config", AuthController.getConfig);
authRouter.post("/setup", passwordLoginLimiter, AuthController.setupAdmin);
authRouter.post("/login", passwordLoginLimiter, AuthController.passwordLogin);
authRouter.post(
  "/change-password",
  requireDashboardAuth,
  authLimiter,
  AuthController.changePassword,
);
authRouter.get("/oidc/login", authLimiter, AuthController.oidcLogin);
authRouter.get("/oidc/callback", authLimiter, AuthController.oidcCallback);
authRouter.get("/me", requireDashboardAuth, AuthController.me);
authRouter.post("/logout", AuthController.logout);
