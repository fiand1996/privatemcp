import { Router } from "express";
import { UserRole } from "@repo/contracts";
import {
  requireDashboardAuth,
  requireRole,
} from "../../../common/middleware/auth.middleware.js";
import { EndpointsController } from "../controller/endpoints.controller.js";

export const endpointsRouter = Router();

endpointsRouter.use(requireDashboardAuth);
endpointsRouter.get("/", EndpointsController.list);
endpointsRouter.get("/:id", EndpointsController.getById);
endpointsRouter.post("/", requireRole([UserRole.ADMIN]), EndpointsController.create);
endpointsRouter.patch(
  "/:id",
  requireRole([UserRole.ADMIN]),
  EndpointsController.update,
);
endpointsRouter.delete(
  "/:id",
  requireRole([UserRole.ADMIN]),
  EndpointsController.remove,
);
