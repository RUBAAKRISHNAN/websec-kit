import { randomUUID } from "node:crypto";
import type { ServerResponse } from "node:http";
import type { Application, Request, RequestHandler } from "express";
import { pinoHttp } from "pino-http";
import { pathOf, type WebsecContext } from "./context";

/** Request ids we accept from a trusted upstream: short, plain characters only. */
const SAFE_REQUEST_ID = /^[\w-]{1,64}$/;

/** How many requests to watch before deciding no proxy header is coming. */
const PROXY_SAMPLE = 50;

/**
 * Step 1: request id, logger and client-IP settings.
 *
 * WHY FIRST: every later step (including the ones that block requests) logs
 * with this request id, and the rate limiter needs the right client IP, which
 * depends on the "trust proxy" setting applied here.
 */
export function createRequestContext(ctx: WebsecContext): RequestHandler {
  const { logging, trustProxy, strict } = ctx.config;
  const headerName = logging.requestIdHeader;

  const httpLogger = pinoHttp({
    logger: ctx.logger,
    autoLogging: logging.enabled,
    // Give our serializers the raw objects, and log only safe fields: method,
    // path without query string, status. Headers and bodies never get logged.
    wrapSerializers: false,
    serializers: {
      req: (req: unknown) => safeRequestSummary(req),
      res: (res: unknown) => ({ statusCode: (res as Partial<ServerResponse>).statusCode }),
    },
    customLogLevel: (_req, res, error) => {
      if (error !== undefined || res.statusCode >= 500) return "error";
      return res.statusCode >= 400 ? "warn" : "info";
    },
    genReqId: (req, res) => {
      const incoming = req.headers[headerName.toLowerCase()];
      // An incoming id is attacker-controlled unless a trusted proxy sets it.
      const id =
        logging.trustRequestIdHeader &&
        typeof incoming === "string" &&
        SAFE_REQUEST_ID.test(incoming)
          ? incoming
          : randomUUID();
      res.setHeader(headerName, id);
      return id;
    },
  });

  const configuredApps = new WeakSet<Application>();
  const watchProxy = proxyWatcher(ctx);

  return function requestContext(req, res, next) {
    // Apply trustProxy to the app once. Express computes req.ip from it, and
    // the rate limiter and logs use req.ip.
    if (!configuredApps.has(req.app)) {
      req.app.set("trust proxy", typeof trustProxy === "object" ? [...trustProxy] : trustProxy);
      // Express decides from its own "env" setting (default "development"
      // when NODE_ENV is unset) whether its fallback error page shows stack
      // traces. In strict mode, make sure it never does.
      if (strict) req.app.set("env", "production");
      configuredApps.add(req.app);
    }
    watchProxy(req, strict);
    httpLogger(req, res);
    next();
  };
}

function safeRequestSummary(req: unknown): Record<string, unknown> {
  if (typeof req !== "object" || req === null) return {};
  const r = req as { id?: unknown; method?: unknown; originalUrl?: string; url?: string };
  return { id: r.id, method: r.method, path: pathOf(r) };
}

/**
 * Two common deployment mistakes, each warned about once:
 * - strict mode, trustProxy false, but X-Forwarded-For arrives: the app sits
 *   behind a proxy, so every client shares the proxy's IP for rate limiting.
 * - trustProxy on, but no forwarded header in the first requests: there may
 *   be no proxy at all, so clients could fake their IP with that header.
 */
function proxyWatcher(ctx: WebsecContext): (req: Request, strict: boolean) => void {
  const { trustProxy } = ctx.config;
  let warnedIgnored = false;
  let sawForwarded = false;
  let seen = 0;
  return (req, strict) => {
    const forwarded = req.headers["x-forwarded-for"] !== undefined;
    if (forwarded) sawForwarded = true;
    if (trustProxy === false) {
      if (strict && forwarded && !warnedIgnored) {
        warnedIgnored = true;
        ctx.logger.warn(
          "websec-kit: X-Forwarded-For arrived but trustProxy is false, so all clients share the proxy's IP for rate limits. Set trustProxy to your proxy hop count.",
        );
      }
      return;
    }
    if (sawForwarded || seen > PROXY_SAMPLE) return;
    seen++;
    if (seen === PROXY_SAMPLE) {
      ctx.logger.warn(
        `websec-kit: trustProxy is set but none of the first ${String(PROXY_SAMPLE)} requests had X-Forwarded-For. Without a proxy, set trustProxy to false so clients cannot fake their IP.`,
      );
    }
  };
}
