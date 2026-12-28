import type { Request, Response, NextFunction } from "express";
import { UnauthorizedError } from "../../../common/errors/index.js";
import { testToolSchema } from "../dto/tools.dto.js";
import { ToolsPlaygroundService } from "../service/tools-playground.service.js";

export class ToolsController {
  static async testTool(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      if (!req.dashboardUser) {
        throw new UnauthorizedError("Dashboard authentication required");
      }
      const input = testToolSchema.parse(req.body);
      const result = await ToolsPlaygroundService.execute(
        req.dashboardUser,
        input,
      );
      res.json(result);
    } catch (err) {
      next(err);
    }
  }
}
