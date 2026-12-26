import { Router } from "express";
import { requireDashboardAuth } from "../../../common/middleware/auth.middleware.js";
import { ApiKeysController } from "../controller/api-keys.controller.js";

export const apiKeysRouter = Router();

apiKeysRouter.use(requireDashboardAuth);
apiKeysRouter.get("/", ApiKeysController.list);
apiKeysRouter.post("/", ApiKeysController.create);
apiKeysRouter.post("/:id/revoke", ApiKeysController.revoke);
apiKeysRouter.delete("/:id", ApiKeysController.remove);
