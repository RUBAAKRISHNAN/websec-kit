import { WebsecConfigError, type RateLimitStoreLike } from "@websec-kit/core";
import type { Request, RequestHandler } from "express";
import { rateLimit, type Store } from "express-rate-limit";
import { logBlocked, sendError, type WebsecContext } from "./context";

export type LimiterName = "global" | "auth";

interface LimiterSettings {
  windowMs: number;
  limit: number;
  onStoreError: "allow" | "block";
  skipSuccessfulRequests?: boolean;
}

/** A shared store (e.g. Redis) failed. Never carries the store's own message to clients. */
export class RateLimitStoreError extends Error {
  override name = "RateLimitStoreError";
}

/** How often a failing store may be logged, per limiter. */
const STORE_ERROR_LOG_INTERVAL_MS = 60_000;

const REQUIRED_STORE_METHODS = ["increment", "decrement", "resetKey"] as const;

/**
 * Calls the user's rateLimit.store factory and checks the result has the
 * methods express-rate-limit needs. A wrong store is a startup error, not a
 * surprise on the first request.
 */
function storeFrom(
  ctx: WebsecContext,
  name: LimiterName,
  windowMs: number,
): RateLimitStoreLike | undefined {
  const factory = ctx.config.rateLimit.store;
  if (factory === undefined) return undefined;
  const store: unknown = factory({ name, prefix: `websec:${name}:`, windowMs });
  const missing =
    typeof store === "object" && store !== null
      ? REQUIRED_STORE_METHODS.filter(
          (m) => typeof (store as Record<string, unknown>)[m] !== "function",
        )
      : [...REQUIRED_STORE_METHODS];
  if (missing.length > 0) {
    throw new WebsecConfigError([
      {
        path: "rateLimit.store",
        message: `the store returned for the "${name}" limiter is missing ${missing.map((m) => `${m}()`).join(", ")}. It must follow the express-rate-limit Store interface.`,
      },
    ]);
  }
  return store as RateLimitStoreLike;
}

/**
 * Wraps the user's store:
 * - every key gets the limiter's own prefix, so global and auth counts can
 *   never mix even if the store ignores the prefix it was given;
 * - any failure becomes a RateLimitStoreError (the original message, which
 *   may contain a connection string, never reaches a client).
 */
class PrefixedStore implements Store {
  readonly localKeys: boolean;
  readonly prefix: string;

  constructor(
    private readonly inner: RateLimitStoreLike,
    prefix: string,
    private readonly onError: () => void,
  ) {
    this.prefix = prefix;
    this.localKeys = inner.localKeys ?? false;
  }

  init(options: Parameters<NonNullable<Store["init"]>>[0]): void {
    // init's options type is the limiter's options; the user store's own type for it is opaque to us.
    // express-rate-limit doesn't wait for init(), so a failure here would be
    // an unhandled rejection (which crashes Node by default). Log it instead;
    // the store's next increment() will fail too and onStoreError applies.
    this.call(() => this.inner.init?.(options as never)).catch(this.onError);
  }

  async increment(key: string): Promise<{ totalHits: number; resetTime: Date | undefined }> {
    const result = (await this.call(() => this.inner.increment(this.prefix + key))) as {
      totalHits?: unknown;
      resetTime?: unknown;
    } | null;
    // A broken store answering NaN, null or a string would make every
    // "hits > limit" comparison false, silently turning the limiter off.
    // Treat that as a store failure so onStoreError decides.
    const totalHits = result?.totalHits;
    if (typeof totalHits !== "number" || !Number.isFinite(totalHits) || totalHits < 0) {
      throw new RateLimitStoreError("rate-limit store returned an invalid count");
    }
    const resetTime = result?.resetTime instanceof Date ? result.resetTime : undefined;
    return { totalHits, resetTime };
  }

  async decrement(key: string): Promise<void> {
    // Used after a response (skipSuccessfulRequests). Nothing to fail closed on here.
    await this.call(() => this.inner.decrement(this.prefix + key)).catch(() => undefined);
  }

  async resetKey(key: string): Promise<void> {
    await this.call(() => this.inner.resetKey(this.prefix + key));
  }

  private async call(fn: () => unknown): Promise<unknown> {
    try {
      return await fn();
    } catch {
      throw new RateLimitStoreError("rate-limit store failed");
    }
  }
}

/**
 * A limiter keyed by client IP (`req.ip`, which follows trustProxy). With no
 * rateLimit.store, counts live in this process's memory; with one, every
 * server sharing that store shares the count.
 *
 * When the store fails, onStoreError decides: "allow" lets the request through
 * unlimited (keeps the site up), "block" answers 503 (keeps logins safe).
 * Either way the failure is logged at most once a minute per limiter.
 */
export function createLimiter(
  ctx: WebsecContext,
  name: LimiterName,
  settings: LimiterSettings,
): RequestHandler {
  const rl = ctx.config.rateLimit;
  const userStore = storeFrom(ctx, name, settings.windowMs);
  let lastStoreLog = Number.NEGATIVE_INFINITY;
  const logStoreError = (): void => {
    const now = Date.now();
    if (now - lastStoreLog < STORE_ERROR_LOG_INTERVAL_MS) return;
    lastStoreLog = now;
    ctx.logger.error(
      { limiter: name, onStoreError: settings.onStoreError },
      `websec-kit: the rate-limit store failed (${settings.onStoreError === "allow" ? "requests pass without limiting" : "requests get 503"}).`,
    );
  };

  const limiter = rateLimit({
    windowMs: settings.windowMs,
    limit: settings.limit,
    skipSuccessfulRequests: settings.skipSuccessfulRequests ?? false,
    standardHeaders: rl.standardHeaders,
    legacyHeaders: rl.legacyHeaders,
    ...(userStore === undefined
      ? {}
      : { store: new PrefixedStore(userStore, `websec:${name}:`, logStoreError) }),
    passOnStoreError: settings.onStoreError === "allow",
    // express-rate-limit reports store errors through this logger. Ours is
    // throttled and never includes the store's error message.
    logger: { error: logStoreError, warn: logStoreError },
    // We log our own short trust-proxy warnings (requestContext.ts), so these
    // two console checks would only repeat them. All other checks stay on.
    validate: { trustProxy: false, xForwardedForHeader: false },
    handler: (req, res) => {
      logBlocked(ctx, req, "RATE_LIMITED");
      sendError(req, res, 429, "RATE_LIMITED", "Too many requests. Please try again later.");
    },
  });

  return function rateLimited(req, res, next) {
    void limiter(req, res, (error?: unknown) => {
      if (error instanceof RateLimitStoreError) {
        logStoreError();
        sendError(req, res, 503, "RATE_LIMIT_UNAVAILABLE", "Please try again later.");
        return;
      }
      next(error);
    });
  };
}

/**
 * rateLimit.global.skip: only an exact `true` skips. A throwing function
 * counts the request (fails closed) instead of answering 500.
 */
function skipped(skip: (req: Request) => boolean, req: Request): boolean {
  try {
    // Typed boolean, but user code may return anything: only true skips.
    const decision: unknown = skip(req);
    return decision === true;
  } catch {
    return false;
  }
}

/**
 * Step 4: global rate limit.
 *
 * WHY HERE: before body parsing, so a flood of large requests is rejected
 * before we spend memory and CPU parsing their bodies.
 */
export function createGlobalRateLimit(ctx: WebsecContext): RequestHandler {
  const limiter = createLimiter(ctx, "global", ctx.config.rateLimit.global);
  const skip = ctx.config.rateLimit.global.skip;
  return function globalRateLimit(req, res, next) {
    if (skip !== undefined && skipped(skip, req)) {
      next();
      return;
    }
    limiter(req, res, next);
  };
}

/**
 * The strict limiter for login, signup and password reset. ONE per websec()
 * instance: every route using authLimiter() shares its count, so an attacker
 * can't get 5 guesses on login and 5 more on password reset.
 */
export function createAuthRateLimit(ctx: WebsecContext): RequestHandler {
  const limiter = createLimiter(ctx, "auth", ctx.config.rateLimit.authRoutes);
  return function authLimiter(req, res, next) {
    limiter(req, res, next);
  };
}
