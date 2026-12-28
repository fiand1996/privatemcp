import { Router } from "express";
import { CONFIG } from "../../../common/config/index.js";

export const healthRouter = Router();

healthRouter.get("/ready", (_req, res) => {
  res.json({
    status: "ok",
    version: CONFIG.APP_VERSION,
    timestamp: Date.now(),
  });
});
