import type { Request, Response, NextFunction } from "express";
import { ZodError } from "zod";
import { CONFIG } from "../config/index.js";
import { AppError } from "../errors/index.js";
import { createScopedLogger } from "../logger/index.js";

const log = createScopedLogger("ErrorHandler");

export function errorHandler(
  err: unknown,
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  void next;

  if (err instanceof ZodError) {
    log.warn(
      { method: req.method, path: req.originalUrl, issues: err.issues },
      "Request validation error",
    );
    res.status(400).json({
      error: "VALIDATION_ERROR",
      message: err.issues
        .map((i) => `${i.path.join(".")}: ${i.message}`)
        .join("; "),
      issues: err.issues,
    });
    return;
  }

  if (err instanceof AppError) {
    log.warn(
      { method: req.method, path: req.originalUrl, code: err.code, status: err.statusCode },
      err.message,
    );
    res.status(err.statusCode).json({
      error: err.code,
      message: err.message,
    });
    return;
  }

  log.error({ err }, "Unhandled Express API error");
  const message =
    !CONFIG.IS_PROD && err instanceof Error
      ? err.message
      : "Internal server error";
  res.status(500).json({ error: "INTERNAL_ERROR", message });
}
