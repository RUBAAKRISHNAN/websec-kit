import { resolveConfig, type ResolveOptions, type WebsecUserConfig } from "@websec-kit/core";
import type { ErrorRequestHandler, Request, RequestHandler, Response } from "express";
import { createRequireAuth, createRequireOwner, type OwnerLookup, type VerifyFn } from "./access";
import { createBodyParsers } from "./body";
import type { WebsecContext } from "./context";
import { createCookieParser, setSecureCookie, type SecureCookieOptions } from "./cookies";
import { createCorsPolicy } from "./cors";
import { createCsrf, type CsrfTools } from "./csrf";
import { createCspNonce } from "./cspNonce";
import { createErrorHandler, createNotFound } from "./errors";
import { createSecurityHeaders } from "./headers";
import { createLogger } from "./logger";
import { createAuthRateLimit, createGlobalRateLimit } from "./rateLimit";
import { createRequestContext } from "./requestContext";
import {
  createGuardParams,
  createHtmlSanitizer,
  createNoSqlKeyBlocker,
  createParameterPollution,
  createPrototypeKeyBlocker,
} from "./sanitize";
import { createValidate, type ValidationSchemas } from "./validate";
import { createGuardBody, type GuardBodyOptions } from "./guardBody";

/** The helpers attached to the array websec() returns. */
export interface WebsecHelpers {
  /** The resolved, frozen config (secrets hidden). */
  readonly context: WebsecContext;
  /** Strict limiter for login, signup and password-reset routes (rateLimit.authRoutes). */
  authLimiter(): RequestHandler;
  /** Validates body/query/params with any Standard Schema (zod, valibot, ...). */
  validate(schemas: ValidationSchemas): RequestHandler;
  /** 401 unless verify(req) returns a user; sets req.user. */
  requireAuth(verify: VerifyFn): RequestHandler;
  /** 403 unless getOwnerId(req) equals req.user.id. */
  requireOwner(getOwnerId: OwnerLookup): RequestHandler;
  /** Blocks "$"-prefixed route params and sanitizes the rest (params are empty in global middleware). */
  guardParams(): RequestHandler;
  /** NoSQL/HTML checks for bodies read by a route's own parser. Place it after that parser. */
  guardBody(options?: GuardBodyOptions): RequestHandler;
  /** Sets a cookie with the safe defaults; returns the final name (maybe "__Host-" prefixed). */
  secureCookie(res: Response, name: string, value: string, options?: SecureCookieOptions): string;
  /** Adds a fresh CSP nonce for this response in res.locals.nonce. */
  cspNonce(): RequestHandler;
  /** A CSRF token for this browser (also sets the CSRF cookie). */
  csrfToken(req: Request, res: Response): string;
  /** GET handler that answers { csrfToken } (a 404 when CSRF is disabled). */
  csrfRoute(): RequestHandler;
  /** JSON 404. Mount after your routes. */
  notFound(): RequestHandler;
  /** JSON error handler. Mount LAST, after notFound(). */
  errorHandler(): ErrorRequestHandler;
}

/** What websec() returns: the ordered middleware, usable with app.use(), plus helpers. */
export type WebsecStack = RequestHandler[] & WebsecHelpers;

function passThrough(name: string): RequestHandler {
  const fn: RequestHandler = (_req, _res, next) => {
    next();
  };
  Object.defineProperty(fn, "name", { value: name });
  return fn;
}

/**
 * Builds one websec instance. The config is resolved (and checked) once, here,
 * at startup: a bad config fails immediately instead of on the first request.
 */
export function createInstance(
  userConfig: WebsecUserConfig = {},
  options: ResolveOptions = {},
): WebsecStack {
  const config = resolveConfig(userConfig, options);
  const ctx: WebsecContext = { config, logger: createLogger(config) };
  const csrf: CsrfTools | undefined = config.csrf.enabled ? createCsrf(ctx) : undefined;
  const { sanitize, rateLimit } = config;
  if (!config.bodyLimit.enabled && sanitize.enabled) {
    (options.warn ?? console.warn)(
      "websec-kit: bodyLimit is disabled, so websec does not parse bodies and the NoSQL/HTML checks never see them. Bodies parsed later by your own parsers are NOT checked.",
    );
  }

  // THE ORDER MATTERS. Each step's WHY is in its own file.
  const steps: RequestHandler[] = [
    createRequestContext(ctx), // 1 request id, logger, trust proxy
  ];
  if (config.headers.enabled) steps.push(createSecurityHeaders(ctx)); // 2
  if (config.cors.enabled) steps.push(createCorsPolicy(ctx)); // 3
  if (rateLimit.enabled && rateLimit.global.enabled) steps.push(createGlobalRateLimit(ctx)); // 4
  if (config.bodyLimit.enabled) steps.push(...createBodyParsers(ctx)); // 5
  steps.push(createCookieParser(ctx)); // 6 (CSRF and signed cookies need it)
  if (sanitize.enabled) {
    if (sanitize.prototypeKeys.enabled) steps.push(createPrototypeKeyBlocker(ctx)); // 7
    if (sanitize.hpp.enabled) steps.push(createParameterPollution(ctx));
    if (sanitize.noSqlKeys.enabled) steps.push(createNoSqlKeyBlocker(ctx));
    if (sanitize.html.enabled) steps.push(createHtmlSanitizer(ctx));
  }
  if (csrf !== undefined) steps.push(csrf.middleware); // 8
  // 9 = your routes. 10 = notFound() + errorHandler(), mounted by you or by protect().

  const requireCsrf = (): CsrfTools => {
    if (csrf === undefined)
      throw new Error("websec-kit: CSRF is disabled (csrf.enabled is false).");
    return csrf;
  };

  // Built at startup (not on first use) so a bad rateLimit.store fails immediately.
  const authLimiter =
    rateLimit.enabled && rateLimit.authRoutes.enabled
      ? createAuthRateLimit(ctx)
      : passThrough("authLimiter");

  const helpers: WebsecHelpers = {
    context: ctx,
    // The same limiter every time: one shared count for all auth routes.
    authLimiter: () => authLimiter,
    validate: (schemas) => createValidate(ctx, schemas),
    requireAuth: (verify) => createRequireAuth(ctx, verify),
    requireOwner: (getOwnerId) => createRequireOwner(ctx, getOwnerId),
    guardParams: () => createGuardParams(ctx),
    guardBody: (opts) => createGuardBody(ctx, opts),
    secureCookie: (res, name, value, opts) => setSecureCookie(ctx, res, name, value, opts),
    cspNonce: () => createCspNonce(ctx),
    csrfToken: (req, res) => requireCsrf().token(req, res),
    csrfRoute: () =>
      function csrfRoute(req, res, next) {
        // With CSRF turned off there is no token to hand out: fall through to a 404.
        if (csrf === undefined) {
          next();
          return;
        }
        res.set("Cache-Control", "no-store");
        res.json({ csrfToken: csrf.token(req, res) });
      },
    notFound: () => createNotFound(),
    errorHandler: () => createErrorHandler(ctx),
  };
  return Object.assign(steps, helpers);
}
