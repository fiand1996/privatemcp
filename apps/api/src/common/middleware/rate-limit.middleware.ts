import type { Request, Response, NextFunction } from "express";
import { extractClientIp } from "./request-context.js";

interface Bucket {
  count: number;
  resetAt: number;
}

const DEFAULT_MAX_BUCKETS = 10_000;

export function createRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
  maxBuckets?: number;
  keyGenerator?: (req: Request) => string;
  onLimitExceeded?: (req: Request, key: string) => void;
}) {
  const buckets = new Map<string, Bucket>();
  const maxBuckets = options.maxBuckets ?? DEFAULT_MAX_BUCKETS;

  const pruneExpired = (now: number) => {
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now) {
        buckets.delete(key);
      }
    }
  };

  // Periodically prune expired buckets to bound memory usage
  const cleanupTimer = setInterval(() => {
    pruneExpired(Date.now());
  }, Math.max(options.windowMs, 60_000));
  cleanupTimer.unref();

  return (req: Request, res: Response, next: NextFunction): void => {
    if (options.maxRequests <= 0) {
      next();
      return;
    }

    const identity = options.keyGenerator
      ? options.keyGenerator(req)
      : extractClientIp(req) || "unknown";
    const key = `${options.keyPrefix}:${identity}`;
    const now = Date.now();

    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      if (!bucket && buckets.size >= maxBuckets) {
        pruneExpired(now);
        while (buckets.size >= maxBuckets) {
          const oldestKey = buckets.keys().next().value;
          if (oldestKey === undefined) break;
          buckets.delete(oldestKey);
        }
      }
      bucket = { count: 0, resetAt: now + options.windowMs };
      buckets.set(key, bucket);
    }

    bucket.count += 1;
    const remaining = Math.max(0, options.maxRequests - bucket.count);
    res.setHeader("X-RateLimit-Limit", String(options.maxRequests));
    res.setHeader("X-RateLimit-Remaining", String(remaining));

    if (bucket.count > options.maxRequests) {
      const retryAfterSec = Math.max(
        1,
        Math.ceil((bucket.resetAt - now) / 1000),
      );
      res.setHeader("Retry-After", String(retryAfterSec));
      options.onLimitExceeded?.(req, key);
      res.status(429).json({
        error: "TOO_MANY_REQUESTS",
        message: "Rate limit exceeded. Please retry later.",
      });
      return;
    }

    next();
  };
}
