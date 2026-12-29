import { z } from "zod";
import {
  DASHBOARD_ANALYTICS_RANGES,
  DashboardAnalyticsRange,
} from "@repo/contracts";

export const dashboardAnalyticsQuerySchema = z.object({
  range: z
    .enum(DASHBOARD_ANALYTICS_RANGES)
    .optional()
    .default(DashboardAnalyticsRange.LAST_24H),
});

export type DashboardAnalyticsQueryDto = z.infer<
  typeof dashboardAnalyticsQuerySchema
>;
