import type { Request, RequestHandler } from "express";
import hpp from "hpp";
import DOMPurify from "isomorphic-dompurify";
import { logBlocked, sendError, type WebsecContext } from "./context";

/*
 * Step 7: parameter pollution, NoSQL operator keys, dangerous HTML.
 *
 * WHY HERE: after the body parsers (there is a body to inspect) and before
 * CSRF and the routes, so routes only ever see cleaned input.
 *
 * These are defence in depth. The real fixes are parameterised queries and
 * encoding output when rendering HTML.
 */

/**
 * Express 5 defines `req.query` as a getter that re-parses the URL on every
 * read, so assigning to it (as hpp and our sanitizer do) is silently ignored.
 * Pinning the current value as a normal, writable property makes assignment
 * work the same on Express 4 and 5.
 */
export function pinQuery(req: Request): void {
  const query: unknown = req.query;
  Object.defineProperty(req, "query", {
    value: query,
    writable: true,
    configurable: true,
    enumerable: true,
  });
}

export function createParameterPollution(ctx: WebsecContext): RequestHandler {
  const middleware = hpp({ whitelist: [...ctx.config.sanitize.hpp.whitelist] });
  return function parameterPollution(req, res, next) {
    pinQuery(req);
    middleware(req, res, next);
  };
}

/** Keys MongoDB-style databases treat as operators or paths. */
export function isDangerousKey(key: string): boolean {
  return key.startsWith("$") || key.includes(".") || /\[\s*\$/.test(key);
}

/** Walks objects and arrays without recursion (deep JSON can't overflow the stack). */
export function walk(
  root: unknown,
  visit: (container: Record<string, unknown>, key: string) => boolean,
): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const value = stack.pop();
    if (typeof value !== "object" || value === null) continue;
    const container = value as Record<string, unknown>;
    for (const key of Object.keys(container)) {
      if (visit(container, key)) return true;
      stack.push(container[key]);
    }
  }
  return false;
}

export function createNoSqlKeyBlocker(ctx: WebsecContext): RequestHandler {
  return function noSqlKeyBlocker(req, res, next) {
    pinQuery(req);
    const found = [req.body, req.query].some((root) =>
      walk(root, (_c, key) => isDangerousKey(key)),
    );
    if (found) {
      logBlocked(ctx, req, "NOSQL_KEY_BLOCKED");
      sendError(req, res, 400, "NOSQL_KEY_BLOCKED", "Request contains a forbidden key.");
      return;
    }
    next();
  };
}

/** URL schemes that run script when used in a link or src (the colon is required). */
const DANGEROUS_SCHEME = /^(javascript:|vbscript:|data:text\/html)/;

/**
 * Fields whose value must reach the app byte for byte: rewriting a password
 * would lock the user out, and secrets/tokens are compared exactly. They
 * are never rendered as HTML, so sanitizing them protects nothing.
 */
const VERBATIM_KEY =
  /^(?:[a-z]*[_-]?)?(?:password|passwd|passphrase|secret|token)$|(?:password|passwd|passphrase|secret|token)(?:[_-]?(?:confirm|confirmation|again|repeat))?$/i;
/** Looks like markup: "<" followed by a letter, "/", "!" or "?". */
const MARKUP = /<[a-z!/?]/i;

/**
 * Cleans one string:
 * - a whole value that is a javascript:, vbscript: or data:text/html URL
 *   becomes "" (browsers ignore spaces and control characters inside the
 *   scheme, so those are removed before checking);
 * - a value containing markup is passed through DOMPurify, which removes
 *   scripts, event handlers and dangerous URLs but keeps harmless tags.
 * Plain text is left alone (DOMPurify would turn "&" into "&amp;").
 */
export function sanitizeString(value: string): string {
  // eslint-disable-next-line no-control-regex -- control characters are exactly what we strip here
  const compact = value.replace(/[\u0000- ]/g, "").toLowerCase();
  if (DANGEROUS_SCHEME.test(compact)) return "";
  return MARKUP.test(value) ? DOMPurify.sanitize(value) : value;
}

export function sanitizeTree(root: unknown): void {
  walk(root, (container, key) => {
    const value = container[key];
    if (typeof value === "string" && !VERBATIM_KEY.test(key))
      container[key] = sanitizeString(value);
    return false;
  });
}

export function createHtmlSanitizer(): RequestHandler {
  return function htmlSanitizer(req, _res, next) {
    // Without this, Express 5 would hand routes a fresh, unsanitized query.
    pinQuery(req);
    if (typeof req.body === "string") req.body = sanitizeString(req.body);
    else sanitizeTree(req.body);
    sanitizeTree(req.query);
    next();
  };
}

/**
 * Route params are filled in by the router AFTER global middleware runs, so
 * the global steps cannot see them. Use this on routes with params:
 * `app.get("/items/:id", security.guardParams(), handler)`.
 */
export function createGuardParams(ctx: WebsecContext): RequestHandler {
  const htmlOn = ctx.config.sanitize.enabled && ctx.config.sanitize.html.enabled;
  return function guardParams(req, res, next) {
    const params = req.params as Record<string, string | string[] | undefined>;
    for (const [key, raw] of Object.entries(params)) {
      if (raw === undefined) continue;
      // Express 5 wildcard params ("/files/*path") are arrays of segments.
      const values = Array.isArray(raw) ? raw : [raw];
      if (values.some((value) => value.startsWith("$"))) {
        logBlocked(ctx, req, "NOSQL_KEY_BLOCKED", { param: key });
        sendError(req, res, 400, "NOSQL_KEY_BLOCKED", "Request contains a forbidden value.");
        return;
      }
      if (htmlOn) params[key] = Array.isArray(raw) ? raw.map(sanitizeString) : sanitizeString(raw);
    }
    next();
  };
}
