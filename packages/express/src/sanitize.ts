import type { NextFunction, Request, RequestHandler, Response } from "express";
import hpp from "hpp";
import { purifier } from "./purify";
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

/**
 * Prototype-pollution keys. A request is refused when the PATH to any value
 * (the parent keys plus the key itself, each split into segments on ".",
 * "[" and "]") contains "__proto__", or "constructor" directly followed by
 * "prototype". So all of these are caught:
 * - an own key "__proto__" at any depth (also inside arrays);
 * - {"constructor": {"prototype": ...}};
 * - flat keys that parsers or path helpers expand later: "__proto__[x]",
 *   "constructor[prototype][x]", "a.__proto__", "a['__proto__']" (quotes
 *   around a segment are ignored, as lodash-style path parsers read them);
 * - a path split across levels: {"a.constructor": {"prototype": ...}} or
 *   {"constructor": {"prototype.x": ...}}.
 * "constructor" or "prototype" on their own are ordinary names and allowed.
 */
export function pathSegments(key: string): string[] {
  return key
    .split(/[.[\]]/)
    .map((segment) => segment.trim().replace(/^(["'])(.*)\1$/, "$2"))
    .filter((segment) => segment !== "");
}

/** True if the segments contain "__proto__", or "constructor" then "prototype". */
function isPrototypeSegments(segments: readonly string[]): boolean {
  return segments.some(
    (segment, i) =>
      segment === "__proto__" || (segment === "constructor" && segments[i + 1] === "prototype"),
  );
}

/** True if this one key (a flat path such as "a[__proto__]") is a prototype path. */
export function isPrototypePath(key: string): boolean {
  return isPrototypeSegments(pathSegments(key));
}

/**
 * True if the tree (body or query) holds a prototype-pollution path; own
 * keys only. Like walk() (iterative, cycle-safe, MAX_DEPTH), but each entry
 * carries the segments of its parent keys, so a path split across nesting
 * levels is seen whole. Only the last segment of the parent path matters
 * for "constructor" + "prototype", so only that one is carried along.
 */
export function hasPrototypeKey(root: unknown): boolean {
  const seen = new WeakSet();
  const stack: { value: unknown; depth: number; last: string | undefined }[] = [
    { value: root, depth: 0, last: undefined },
  ];
  while (stack.length > 0) {
    const { value, depth, last } = stack.pop() as (typeof stack)[number];
    if (typeof value !== "object" || value === null || seen.has(value)) continue;
    if (depth > MAX_DEPTH) throw new WalkLimitError("Body is nested too deeply to inspect.");
    seen.add(value);
    const isArray = Array.isArray(value);
    const container = value as Record<string, unknown>;
    for (const key of Object.keys(container)) {
      // Array indices are not property names a merge would follow by name:
      // the parent's last segment is kept, so ["constructor"][0]["prototype"]
      // stays an ordinary path (as before).
      const own = isArray ? [] : pathSegments(key);
      const segments = last === undefined ? own : [last, ...own];
      if (isPrototypeSegments(segments)) return true;
      stack.push({ value: container[key], depth: depth + 1, last: isArray ? last : own.at(-1) });
    }
  }
  return false;
}

/**
 * First half of step 7, before hpp (which assigns query keys and would
 * otherwise write through a "__proto__" key).
 */
export function createPrototypeKeyBlocker(ctx: WebsecContext): RequestHandler {
  return function prototypeKeyBlocker(req, res, next) {
    pinQuery(req);
    let found: boolean;
    try {
      found = [req.body, req.query].some(hasPrototypeKey);
    } catch (error) {
      rejectUnwalkable(ctx, req, res, next, error);
      return;
    }
    if (found) {
      logBlocked(ctx, req, "PROTOTYPE_KEY_BLOCKED");
      sendError(req, res, 400, "PROTOTYPE_KEY_BLOCKED", "Request contains a forbidden key.");
      return;
    }
    next();
  };
}

/** Deeper than this, a body is rejected rather than inspected. Real JSON payloads are far shallower. */
export const MAX_DEPTH = 256;

/** Thrown by walk() when a body is too deeply nested to inspect. Answered with 400 BODY_REJECTED. */
export class WalkLimitError extends Error {
  override name = "WalkLimitError";
}

/**
 * Walks objects and arrays without recursion (deep JSON can't overflow the
 * stack). Bodies from custom parsers or earlier middleware can contain
 * cycles or shared objects, which JSON never does: each object is visited
 * at most once, so a cycle can't loop forever and a shared object isn't
 * sanitized twice. Nesting deeper than MAX_DEPTH throws WalkLimitError, so
 * the caller can refuse a body it couldn't fully check instead of letting
 * it through.
 */
export function walk(
  root: unknown,
  visit: (container: Record<string, unknown>, key: string) => boolean,
): boolean {
  const seen = new WeakSet();
  const stack: { value: unknown; depth: number }[] = [{ value: root, depth: 0 }];
  while (stack.length > 0) {
    const { value, depth } = stack.pop() as { value: unknown; depth: number };
    if (typeof value !== "object" || value === null || seen.has(value)) continue;
    if (depth > MAX_DEPTH) throw new WalkLimitError("Body is nested too deeply to inspect.");
    seen.add(value);
    const container = value as Record<string, unknown>;
    for (const key of Object.keys(container)) {
      if (visit(container, key)) return true;
      stack.push({ value: container[key], depth: depth + 1 });
    }
  }
  return false;
}

/** Answers a WalkLimitError with 400 BODY_REJECTED; anything else goes to the error handler. */
export function rejectUnwalkable(
  ctx: WebsecContext,
  req: Request,
  res: Response,
  next: NextFunction,
  error: unknown,
): void {
  if (!(error instanceof WalkLimitError)) {
    next(error);
    return;
  }
  logBlocked(ctx, req, "BODY_REJECTED", { reason: "depth" });
  sendError(req, res, 400, "BODY_REJECTED", "Request body is nested too deeply.");
}

export function createNoSqlKeyBlocker(ctx: WebsecContext): RequestHandler {
  return function noSqlKeyBlocker(req, res, next) {
    pinQuery(req);
    let found: boolean;
    try {
      found = [req.body, req.query].some((root) => walk(root, (_c, key) => isDangerousKey(key)));
    } catch (error) {
      rejectUnwalkable(ctx, req, res, next, error);
      return;
    }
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
 * - a value containing markup is passed through our private DOMPurify instance (purify.ts), which removes
 *   scripts, event handlers and dangerous URLs but keeps harmless tags.
 * Plain text is left alone (DOMPurify would turn "&" into "&amp;").
 */
export function sanitizeString(value: string): string {
  // eslint-disable-next-line no-control-regex -- control characters are exactly what we strip here
  const compact = value.replace(/[\u0000- ]/g, "").toLowerCase();
  if (DANGEROUS_SCHEME.test(compact)) return "";
  return MARKUP.test(value) ? purifier().sanitize(value) : value;
}

export function sanitizeTree(root: unknown): void {
  walk(root, (container, key) => {
    const value = container[key];
    if (typeof value === "string" && !VERBATIM_KEY.test(key))
      container[key] = sanitizeString(value);
    return false;
  });
}

export function createHtmlSanitizer(ctx: WebsecContext): RequestHandler {
  return function htmlSanitizer(req, res, next) {
    // Without this, Express 5 would hand routes a fresh, unsanitized query.
    pinQuery(req);
    try {
      if (typeof req.body === "string") req.body = sanitizeString(req.body);
      else sanitizeTree(req.body);
      sanitizeTree(req.query);
    } catch (error) {
      rejectUnwalkable(ctx, req, res, next, error);
      return;
    }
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
  const protoOn = ctx.config.sanitize.enabled && ctx.config.sanitize.prototypeKeys.enabled;
  return function guardParams(req, res, next) {
    const params = req.params as Record<string, string | string[] | undefined>;
    // Params used together as a path (obj[a][b]): "/:a/:b" with
    // "constructor" and "prototype" must be refused too, not only each alone.
    const all = Object.values(params).flatMap((v) => (v === undefined ? [] : v));
    if (protoOn && isPrototypeSegments(all.flatMap(pathSegments))) {
      logBlocked(ctx, req, "PROTOTYPE_KEY_BLOCKED", { param: Object.keys(params).join(",") });
      sendError(req, res, 400, "PROTOTYPE_KEY_BLOCKED", "Request contains a forbidden value.");
      return;
    }
    for (const [key, raw] of Object.entries(params)) {
      if (raw === undefined) continue;
      // Express 5 wildcard params ("/files/*path") are arrays of segments.
      const values = Array.isArray(raw) ? raw : [raw];
      // A param used as a property name (obj[req.params.key]) must not be "__proto__".
      if (protoOn && values.some(isPrototypePath)) {
        logBlocked(ctx, req, "PROTOTYPE_KEY_BLOCKED", { param: key });
        sendError(req, res, 400, "PROTOTYPE_KEY_BLOCKED", "Request contains a forbidden value.");
        return;
      }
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
