import type { RequestHandler } from "express";
import { rateLimit } from "express-rate-limit";
import { logBlocked, sendError, type WebsecContext } from "./context";

interface LimiterSettings {
  windowMs: number;
  limit: number;
  skipSuccessfulRequests?: boolean;
}

/**
 * A limiter keyed by client IP (`req.ip`, which follows trustProxy). Each call
 * makes its own in-memory store. For several server instances, a shared store
 * (e.g. Redis) is needed; see the README.
 */
export function createLimiter(ctx: WebsecContext, settings: LimiterSettings): RequestHandler {
  const rl = ctx.config.rateLimit;
  return rateLimit({
    windowMs: settings.windowMs,
    limit: settings.limit,
    skipSuccessfulRequests: settings.skipSuccessfulRequests ?? false,
    standardHeaders: rl.standardHeaders,
    legacyHeaders: rl.legacyHeaders,
    // We log our own short trust-proxy warnings (requestContext.ts), so these
    // two console checks would only repeat them. All other checks stay on.
    validate: { trustProxy: false, xForwardedForHeader: false },
    handler: (req, res) => {
      logBlocked(ctx, req, "RATE_LIMITED");
      sendError(req, res, 429, "RATE_LIMITED", "Too many requests. Please try again later.");
    },
  });
}

/**
 * Step 4: global rate limit.
 *
 * WHY HERE: before body parsing, so a flood of large requests is rejected
 * before we spend memory and CPU parsing their bodies.
 */
export function createGlobalRateLimit(ctx: WebsecContext): RequestHandler {
  const limiter = createLimiter(ctx, ctx.config.rateLimit.global);
  return function globalRateLimit(req, res, next) {
    void limiter(req, res, next);
  };
}
