import type { Request, RequestHandler } from "express";
import cors from "cors";
import { logBlocked, type WebsecContext } from "./context";

/**
 * Step 3: CORS.
 *
 * WHY HERE: before the rate limiter, so a browser's preflight (OPTIONS) is
 * answered correctly and cheaply, and before body parsing, so we never parse
 * bodies for requests the browser will refuse anyway.
 *
 * The allowlist is exact-match only. A listed origin is reflected back (with
 * `Vary: Origin`); "*" is only used when configured AND credentials are off
 * (core rejects "*" with credentials).
 */
export function createCorsPolicy(ctx: WebsecContext): RequestHandler {
  const c = ctx.config.cors;
  const allowAll = c.origins.includes("*");
  const allowed = new Set(c.origins);
  // Each foreign origin is logged once, so a flood can't fill the logs.
  // Capped, so an attacker sending random origins can't grow it forever.
  const reported = new Set<string>();
  const MAX_REPORTED = 1000;

  const middleware = cors({
    origin: allowAll
      ? "*"
      : (origin, callback) => {
          callback(null, origin !== undefined && allowed.has(origin));
        },
    credentials: c.credentials,
    methods: [...c.methods],
    allowedHeaders: [...c.allowedHeaders],
    maxAge: c.maxAge,
  });

  return function corsPolicy(req, res, next) {
    const origin = req.headers.origin;
    if (origin !== undefined && !allowAll && !allowed.has(origin) && !isSameOrigin(req, origin)) {
      // The browser enforces CORS; we only skip the headers and log it.
      const key = origin.slice(0, 200);
      if (!reported.has(key) && reported.size < MAX_REPORTED) {
        reported.add(key);
        logBlocked(ctx, req, "CORS_BLOCKED", { origin: key });
      }
    }
    middleware(req, res, next);
  };
}

/** Browsers send Origin on same-origin POSTs too; those are not CORS blocks. */
function isSameOrigin(req: Request, origin: string): boolean {
  const host = req.get("host");
  return host !== undefined && origin === `${req.protocol}://${host}`;
}
