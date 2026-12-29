import { useMemo, useState } from "react";
import { BarChart3, Clock, Layers, Users, Wrench } from "lucide-react";
import {
  AuditAuthType,
  DashboardAnalyticsRange,
  type DashboardAnalyticsResponse,
  type DashboardTrafficBucket,
} from "@repo/contracts";
import { Badge } from "../../common/components/ui/Badge";
import { Card } from "../../common/components/ui/Card";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { cn } from "../../common/lib/utils";

type BreakdownTab = "clients" | "providers";

interface TrafficAnalyticsCardProps {
  analytics: DashboardAnalyticsResponse | null;
  loading: boolean;
  range: DashboardAnalyticsRange;
  onRangeChange: (next: DashboardAnalyticsRange) => void;
}

function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "0ms";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const secs = ms / 1000;
  return secs < 10 ? `${secs.toFixed(2)}s` : `${secs.toFixed(1)}s`;
}

function formatBucketTick(
  bucketStart: number,
  range: DashboardAnalyticsRange,
): string {
  const date = new Date(bucketStart);
  if (range === DashboardAnalyticsRange.LAST_7D) {
    return date.toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
    });
  }
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function formatBucketRangeLabel(
  bucket: DashboardTrafficBucket,
  range: DashboardAnalyticsRange,
  bucketSizeMs: number,
): string {
  const start = new Date(bucket.bucketStart);
  if (range === DashboardAnalyticsRange.LAST_7D) {
    return start.toLocaleDateString(undefined, {
      weekday: "short",
      month: "short",
      day: "numeric",
    });
  }
  const end = new Date(bucket.bucketStart + bucketSizeMs);
  const startStr = start.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  const endStr = end.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  return `${start.toLocaleDateString(undefined, { month: "short", day: "numeric" })}, ${startStr}–${endStr}`;
}

function formatAuthTypeLabel(authType: AuditAuthType): string {
  switch (authType) {
    case AuditAuthType.API_KEY:
      return "API key";
    case AuditAuthType.OAUTH:
      return "OAuth";
    case AuditAuthType.SESSION:
      return "Session";
    default:
      return "Anonymous";
  }
}

export function TrafficAnalyticsCard({
  analytics,
  loading,
  range,
  onRangeChange,
}: TrafficAnalyticsCardProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [breakdownTab, setBreakdownTab] = useState<BreakdownTab>("clients");

  const chartModel = useMemo(() => {
    const buckets = analytics?.buckets ?? [];
    const maxRaw = buckets.reduce((acc, b) => Math.max(acc, b.total), 0);
    const yMax = Math.max(4, Math.ceil(maxRaw / 4) * 4);
    const yMid = Math.round(yMax / 2);
    return { buckets, yMax, yMid };
  }, [analytics?.buckets]);

  const activeBucket =
    hoveredIdx !== null && chartModel.buckets[hoveredIdx]
      ? chartModel.buckets[hoveredIdx]
      : null;

  const successRate = useMemo(() => {
    if (!analytics || analytics.totals.calls === 0) return 100;
    return Math.round(
      (analytics.totals.success / analytics.totals.calls) * 100,
    );
  }, [analytics]);

  const maxClientCalls = useMemo(() => {
    return (
      analytics?.topClients.reduce((acc, c) => Math.max(acc, c.calls), 0) ?? 0
    );
  }, [analytics?.topClients]);

  const svgWidth = 720;
  const svgHeight = 188;
  const padLeft = 36;
  const padRight = 12;
  const padTop = 14;
  const padBottom = 26;
  const plotWidth = svgWidth - padLeft - padRight;
  const plotHeight = svgHeight - padTop - padBottom;
  const bucketCount = Math.max(1, chartModel.buckets.length);
  const slotWidth = plotWidth / bucketCount;
  const barWidth = Math.max(
    8,
    Math.min(range === DashboardAnalyticsRange.LAST_7D ? 44 : 18, slotWidth * 0.62),
  );

  return (
    <Card className="p-4 sm:p-5 space-y-5">
      {/* Header & Range Switch */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="h-9 w-9 rounded-xl bg-accent-subtle text-accent flex items-center justify-center shrink-0">
            <BarChart3 className="h-4.5 w-4.5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-content-primary">
              Activity &amp; Latency
            </h2>
            <p className="text-xs text-content-muted">
              Tool invocation traffic, latency percentiles, and usage breakdowns
            </p>
          </div>
        </div>

        <div
          role="group"
          aria-label="Analytics time range"
          className="inline-flex items-center rounded-xl border border-border-default bg-canvas p-1 self-start sm:self-auto shrink-0"
        >
          <button
            type="button"
            onClick={() => {
              setHoveredIdx(null);
              onRangeChange(DashboardAnalyticsRange.LAST_24H);
            }}
            className={cn(
              "rounded-lg px-3 py-1 text-xs font-semibold transition-all cursor-pointer",
              range === DashboardAnalyticsRange.LAST_24H
                ? "bg-surface-hover text-content-primary border border-border-default"
                : "text-content-muted hover:text-content-primary border border-transparent",
            )}
          >
            24h
          </button>
          <button
            type="button"
            onClick={() => {
              setHoveredIdx(null);
              onRangeChange(DashboardAnalyticsRange.LAST_7D);
            }}
            className={cn(
              "rounded-lg px-3 py-1 text-xs font-semibold transition-all cursor-pointer",
              range === DashboardAnalyticsRange.LAST_7D
                ? "bg-surface-hover text-content-primary border border-border-default"
                : "text-content-muted hover:text-content-primary border border-transparent",
            )}
          >
            7d
          </button>
        </div>
      </div>

      {loading && !analytics ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Skeleton className="h-16 rounded-xl" />
            <Skeleton className="h-16 rounded-xl" />
            <Skeleton className="h-16 rounded-xl" />
            <Skeleton className="h-16 rounded-xl" />
          </div>
          <Skeleton className="h-44 rounded-2xl" />
        </div>
      ) : (
        <>
          {/* Compact KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
              <div className="text-[11px] text-content-muted">
                Tool Calls ({range})
              </div>
              <div className="mt-0.5 text-lg font-bold tabular-nums text-content-primary">
                {analytics?.totals.calls ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
              <div className="text-[11px] text-content-muted">Success Rate</div>
              <div
                className={cn(
                  "mt-0.5 text-lg font-bold tabular-nums",
                  successRate >= 95
                    ? "text-success"
                    : successRate >= 80
                      ? "text-warning"
                      : "text-danger",
                )}
              >
                {successRate}%
              </div>
            </div>
            <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
              <div className="text-[11px] text-content-muted flex items-center gap-1">
                <Clock className="h-3 w-3" />
                <span>Avg Latency</span>
              </div>
              <div className="mt-0.5 text-lg font-bold tabular-nums text-content-primary">
                {formatDurationMs(analytics?.totals.avgDurationMs ?? 0)}
              </div>
            </div>
            <div className="rounded-xl border border-border-subtle bg-canvas px-3.5 py-2.5">
              <div className="text-[11px] text-content-muted flex items-center gap-1">
                <Clock className="h-3 w-3" />
                <span>P95 Latency</span>
              </div>
              <div className="mt-0.5 text-lg font-bold tabular-nums text-accent">
                {formatDurationMs(analytics?.totals.p95DurationMs ?? 0)}
              </div>
            </div>
          </div>

          {/* Traffic Trend Stacked SVG Chart */}
          <div className="rounded-2xl border border-border-subtle bg-canvas/60 p-3.5 sm:p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs min-h-[1.5rem]">
              {activeBucket && analytics ? (
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-semibold text-content-primary">
                    {formatBucketRangeLabel(
                      activeBucket,
                      range,
                      analytics.bucketSizeMs,
                    )}
                  </span>
                  <span className="tabular-nums text-content-secondary">
                    {activeBucket.total} total
                  </span>
                  <span className="tabular-nums text-success">
                    {activeBucket.success} ok
                  </span>
                  <span className="tabular-nums text-warning">
                    {activeBucket.denied} denied
                  </span>
                  <span className="tabular-nums text-danger">
                    {activeBucket.error} error
                  </span>
                </div>
              ) : (
                <span className="text-content-muted">
                  Hover or focus any bar to inspect bucket counts
                </span>
              )}

              <div className="flex items-center gap-3 text-[11px] text-content-muted">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-success" />
                  Success
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-warning" />
                  Denied
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-danger" />
                  Error
                </span>
              </div>
            </div>

            {!analytics || analytics.totals.calls === 0 ? (
              <div className="flex h-36 items-center justify-center rounded-xl border border-dashed border-border-default bg-surface/40 px-4 text-center text-xs text-content-muted">
                No MCP tool calls recorded in the last{" "}
                {range === DashboardAnalyticsRange.LAST_7D
                  ? "7 days"
                  : "24 hours"}
                .
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${svgWidth} ${svgHeight}`}
                className="w-full h-44 sm:h-48 overflow-visible"
                role="img"
                aria-label={`Tool call traffic over the last ${range}`}
                onMouseLeave={() => setHoveredIdx(null)}
              >
                {/* Horizontal gridlines */}
                {[0, 0.5, 1].map((ratio) => {
                  const y = padTop + plotHeight * (1 - ratio);
                  const val =
                    ratio === 0
                      ? 0
                      : ratio === 0.5
                        ? chartModel.yMid
                        : chartModel.yMax;
                  return (
                    <g key={ratio}>
                      <line
                        x1={padLeft}
                        x2={svgWidth - padRight}
                        y1={y}
                        y2={y}
                        strokeDasharray={ratio === 0 ? undefined : "3 3"}
                        className="stroke-border-subtle"
                        strokeWidth={1}
                      />
                      <text
                        x={padLeft - 8}
                        y={y + 3}
                        textAnchor="end"
                        className="fill-content-muted text-[10px] tabular-nums"
                      >
                        {val}
                      </text>
                    </g>
                  );
                })}

                {/* Stacked Bars */}
                {chartModel.buckets.map((bucket, idx) => {
                  const slotX = padLeft + idx * slotWidth;
                  const barX = slotX + (slotWidth - barWidth) / 2;
                  const isHovered = hoveredIdx === idx;
                  const scale = plotHeight / chartModel.yMax;

                  const successH = bucket.success * scale;
                  const deniedH = bucket.denied * scale;
                  const errorH = bucket.error * scale;

                  const baseY = padTop + plotHeight;
                  const successY = baseY - successH;
                  const deniedY = successY - deniedH;
                  const errorY = deniedY - errorH;

                  const showTick =
                    range === DashboardAnalyticsRange.LAST_7D ||
                    idx % 4 === 0 ||
                    idx === chartModel.buckets.length - 1;

                  return (
                    <g
                      key={bucket.bucketStart}
                      tabIndex={0}
                      onMouseEnter={() => setHoveredIdx(idx)}
                      onFocus={() => setHoveredIdx(idx)}
                      onBlur={() => setHoveredIdx(null)}
                      className="cursor-pointer focus:outline-none"
                    >
                      {/* Hover highlight backdrop */}
                      <rect
                        x={slotX + 1}
                        y={padTop}
                        width={Math.max(2, slotWidth - 2)}
                        height={plotHeight}
                        rx={4}
                        className={cn(
                          "transition-colors",
                          isHovered ? "fill-surface-hover/70" : "fill-transparent",
                        )}
                      />

                      {bucket.total === 0 ? (
                        <rect
                          x={barX}
                          y={baseY - 2}
                          width={barWidth}
                          height={2}
                          rx={1}
                          className="fill-muted"
                        />
                      ) : (
                        <>
                          {bucket.success > 0 && (
                            <rect
                              x={barX}
                              y={successY}
                              width={barWidth}
                              height={Math.max(1.5, successH)}
                              rx={bucket.denied === 0 && bucket.error === 0 ? 3 : 0}
                              className="fill-success transition-opacity"
                            />
                          )}
                          {bucket.denied > 0 && (
                            <rect
                              x={barX}
                              y={deniedY}
                              width={barWidth}
                              height={Math.max(1.5, deniedH)}
                              rx={bucket.error === 0 ? 3 : 0}
                              className="fill-warning transition-opacity"
                            />
                          )}
                          {bucket.error > 0 && (
                            <rect
                              x={barX}
                              y={errorY}
                              width={barWidth}
                              height={Math.max(1.5, errorH)}
                              rx={3}
                              className="fill-danger transition-opacity"
                            />
                          )}
                        </>
                      )}

                      {showTick && (
                        <text
                          x={slotX + slotWidth / 2}
                          y={svgHeight - 6}
                          textAnchor="middle"
                          className={cn(
                            "text-[10px] tabular-nums",
                            isHovered
                              ? "fill-content-primary font-semibold"
                              : "fill-content-muted",
                          )}
                        >
                          {formatBucketTick(bucket.bucketStart, range)}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            )}
          </div>

          {/* Bottom Breakdown: Top Tools & Top Clients / Providers */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* Top Tools Table */}
            <div className="lg:col-span-7 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-content-muted flex items-center gap-1.5">
                  <Wrench className="h-3.5 w-3.5 text-accent" />
                  <span>Top Tools</span>
                </h3>
                <span className="text-[11px] text-content-muted">
                  Top {analytics?.topTools.length ?? 0} by calls
                </span>
              </div>

              {!analytics || analytics.topTools.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border-default bg-canvas/50 px-4 py-8 text-center text-xs text-content-muted">
                  No tool invocation metrics yet.
                </div>
              ) : (
                <div className="overflow-x-auto rounded-xl border border-border-subtle bg-canvas/60">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-border-subtle text-[11px] text-content-muted">
                        <th className="px-3 py-2 font-medium">Tool</th>
                        <th className="px-3 py-2 font-medium text-right">
                          Calls
                        </th>
                        <th className="px-3 py-2 font-medium text-right">
                          Err %
                        </th>
                        <th className="px-3 py-2 font-medium text-right">
                          Avg / P95
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border-subtle">
                      {analytics.topTools.map((tool) => {
                        const failCount = tool.errorCount + tool.deniedCount;
                        const errRate =
                          tool.calls > 0
                            ? Math.round((failCount / tool.calls) * 100)
                            : 0;
                        return (
                          <tr
                            key={`${tool.providerId ?? "none"}::${tool.toolName}`}
                            className="hover:bg-surface-hover/50 transition-colors"
                          >
                            <td className="px-3 py-2">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <code className="font-mono font-semibold text-content-primary truncate max-w-[14rem]">
                                  {tool.toolName}
                                </code>
                                {tool.providerId && (
                                  <Badge variant="default">
                                    {tool.providerId}
                                  </Badge>
                                )}
                              </div>
                            </td>
                            <td className="px-3 py-2 text-right font-semibold tabular-nums text-content-primary">
                              {tool.calls}
                            </td>
                            <td className="px-3 py-2 text-right tabular-nums">
                              <span
                                className={cn(
                                  errRate === 0
                                    ? "text-content-muted"
                                    : errRate >= 25
                                      ? "text-danger font-semibold"
                                      : "text-warning font-semibold",
                                )}
                              >
                                {errRate}%
                              </span>
                            </td>
                            <td className="px-3 py-2 text-right tabular-nums text-content-secondary whitespace-nowrap">
                              {formatDurationMs(tool.avgDurationMs)} /{" "}
                              <span className="text-content-primary font-medium">
                                {formatDurationMs(tool.p95DurationMs)}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Top Clients & Per-Provider Breakdown */}
            <div className="lg:col-span-5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-content-muted flex items-center gap-1.5">
                  {breakdownTab === "clients" ? (
                    <Users className="h-3.5 w-3.5 text-accent" />
                  ) : (
                    <Layers className="h-3.5 w-3.5 text-accent" />
                  )}
                  <span>
                    {breakdownTab === "clients"
                      ? "Top Clients"
                      : "Provider Latency"}
                  </span>
                </h3>
                <div className="inline-flex items-center rounded-lg border border-border-default bg-canvas p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setBreakdownTab("clients")}
                    className={cn(
                      "rounded-md px-2 py-0.5 font-semibold transition-colors cursor-pointer",
                      breakdownTab === "clients"
                        ? "bg-surface-hover text-content-primary"
                        : "text-content-muted hover:text-content-primary",
                    )}
                  >
                    Clients
                  </button>
                  <button
                    type="button"
                    onClick={() => setBreakdownTab("providers")}
                    className={cn(
                      "rounded-md px-2 py-0.5 font-semibold transition-colors cursor-pointer",
                      breakdownTab === "providers"
                        ? "bg-surface-hover text-content-primary"
                        : "text-content-muted hover:text-content-primary",
                    )}
                  >
                    Providers
                  </button>
                </div>
              </div>

              {breakdownTab === "clients" ? (
                !analytics || analytics.topClients.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-border-default bg-canvas/50 px-4 py-8 text-center text-xs text-content-muted">
                    No client activity recorded yet.
                  </div>
                ) : (
                  <div className="divide-y divide-border-subtle overflow-hidden rounded-xl border border-border-subtle bg-canvas/60">
                    {analytics.topClients.map((client) => {
                      const pct =
                        maxClientCalls > 0
                          ? Math.max(
                              6,
                              Math.round((client.calls / maxClientCalls) * 100),
                            )
                          : 0;
                      const issues = client.errorCount + client.deniedCount;
                      return (
                        <div
                          key={`${client.authType}::${client.clientName}`}
                          className="px-3 py-2.5 space-y-1.5"
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="font-semibold text-content-primary truncate">
                                {client.clientName}
                              </span>
                              <Badge variant="default">
                                {formatAuthTypeLabel(client.authType)}
                              </Badge>
                            </div>
                            <span className="shrink-0 tabular-nums font-semibold text-content-primary">
                              {client.calls}
                              {issues > 0 && (
                                <span className="ml-1.5 text-[11px] font-normal text-danger">
                                  ({issues} err)
                                </span>
                              )}
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                            <div
                              className="h-full rounded-full bg-accent transition-all"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )
              ) : !analytics || analytics.providers.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border-default bg-canvas/50 px-4 py-8 text-center text-xs text-content-muted">
                  No provider metrics recorded yet.
                </div>
              ) : (
                <div className="divide-y divide-border-subtle overflow-hidden rounded-xl border border-border-subtle bg-canvas/60">
                  {analytics.providers.map((prov) => {
                    const failCount = prov.errorCount + prov.deniedCount;
                    const errRate =
                      prov.calls > 0
                        ? Math.round((failCount / prov.calls) * 100)
                        : 0;
                    return (
                      <div
                        key={prov.providerId}
                        className="flex items-center justify-between gap-2 px-3 py-2.5 text-xs"
                      >
                        <div className="min-w-0">
                          <code className="font-mono font-semibold text-content-primary truncate block">
                            {prov.providerId}
                          </code>
                          <span className="text-[11px] text-content-muted tabular-nums">
                            {prov.calls} calls ·{" "}
                            <span
                              className={cn(
                                errRate > 0 ? "text-danger" : "text-content-muted",
                              )}
                            >
                              {errRate}% err
                            </span>
                          </span>
                        </div>
                        <div className="shrink-0 text-right tabular-nums text-[11px] text-content-secondary">
                          <div>avg {formatDurationMs(prov.avgDurationMs)}</div>
                          <div className="font-semibold text-content-primary">
                            p95 {formatDurationMs(prov.p95DurationMs)}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </Card>
  );
}
