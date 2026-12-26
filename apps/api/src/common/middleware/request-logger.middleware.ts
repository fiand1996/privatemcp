import type { Request, Response, NextFunction } from "express";
import { createScopedLogger } from "../logger/index.js";
import {
  buildRequestContext,
  runWithRequestContext,
} from "./request-context.js";

const log = createScopedLogger("HTTP");

export function requestLogger(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const ctx = buildRequestContext(req);
  res.setHeader("X-Request-Id", ctx.requestId);

  const start = Date.now();
  res.on("finish", () => {
    if (req.path === "/api/v1/health/ready") return;
    log.info(
      {
        requestId: ctx.requestId,
        ip: ctx.ipAddress,
        method: req.method,
        path: req.originalUrl,
        status: res.statusCode,
        durationMs: Date.now() - start,
      },
      `${req.method} ${req.originalUrl} ${res.statusCode}`,
    );
  });

  runWithRequestContext(ctx, () => next());
}
