import { Router } from "express";

export const healthRouter = Router();

healthRouter.get("/ready", (_req, res) => {
  res.json({
    status: "ok",
    version: process.env.APP_VERSION || "0.1.0",
    timestamp: Date.now(),
  });
});
