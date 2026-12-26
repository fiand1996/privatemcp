import { Router } from "express";
import { requireDashboardAuth } from "../../../common/middleware/auth.middleware.js";
import { AuditController } from "../controller/audit.controller.js";

export const auditRouter = Router();

auditRouter.use(requireDashboardAuth);
auditRouter.get("/", AuditController.list);
auditRouter.get("/stats", AuditController.stats);
auditRouter.get("/export", AuditController.exportLogs);
