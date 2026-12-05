import { randomBytes } from "node:crypto";
import type { Request, RequestHandler, Response } from "express";
import { doubleCsrf } from "csrf-csrf";
import { logBlocked, sendError, type WebsecContext } from "./context";

export interface CsrfTools {
  middleware: RequestHandler;
  token: (req: Request, res: Response) => string;
}

/**
 * Wraps the app's session-id hook. If it returns nothing usable (say, no
 * session yet), a fresh random value is used, so no token can validate:
 * failing closed instead of crashing with a 500 or sharing one "" id.
 */
function sessionIdFrom(hook: (req: Request) => string): (req: Request) => string {
  return (req) => {
    const id: unknown = hook(req);
    return typeof id === "string" && id !== "" ? id : randomBytes(32).toString("base64url");
  };
}

/** Name of the signed anonymous browser-id cookie (without prefix). */
const SID_COOKIE = "websec.sid";

/**
 * True when `path` is listed in csrf.ignorePaths: an exact match, or under a
 * "/prefix/*" entry. Paths with "..", "//" or encoded dots never match, so
 * they can't sneak a request past CSRF by path tricks.
 */
export function isIgnoredPath(path: string, ignorePaths: readonly string[]): boolean {
  if (path.includes("..") || path.includes("//") || /%2e/i.test(path)) return false;
  return ignorePaths.some((entry) =>
    entry.endsWith("/*") ? path.startsWith(entry.slice(0, -1)) : path === entry,
  );
}

/**
 * Step 8: CSRF protection (double-submit cookie, via csrf-csrf).
 *
 * WHY HERE: last, right before the routes. It needs cookies (step 6), and
 * it should only run for requests that passed every cheaper check.
 *
 * csrf-csrf 4 binds each token to a "session identifier":
 * - If config.csrf.getSessionIdentifier is set, that is used (best for apps
 *   with logins: bind tokens to the real session).
 * - Otherwise an anonymous id is used: 32 random bytes in an HttpOnly cookie
 *   signed with CSRF_SECRET. Trade-off: tokens are bound to the BROWSER, not
 *   to the logged-in user, and logging in or out does not rotate them.
 */
export function createCsrf(ctx: WebsecContext): CsrfTools {
  const { csrf, cookies, secrets } = ctx.config;
  const secret = secrets["CSRF_SECRET"];
  if (secret === undefined) {
    throw new Error(
      "websec-kit: CSRF protection needs CSRF_SECRET. Keep it in env.requiredSecrets, or set csrf.enabled to false.",
    );
  }
  const sidName = `${cookies.prefix}${SID_COOKIE}`;
  const cookieBase = {
    sameSite: cookies.sameSite,
    secure: cookies.secure,
    httpOnly: true,
    path: "/",
  } as const;
  const issued = new WeakMap<Request, string>();

  /** Reads the signed anonymous id, or creates one and sets its cookie. */
  const anonymousId = (req: Request): string => {
    const signed = (req.signedCookies as Record<string, unknown> | undefined)?.[sidName];
    if (typeof signed === "string" && signed !== "") return signed;
    const existing = issued.get(req);
    if (existing !== undefined) return existing;
    const id = randomBytes(32).toString("base64url");
    issued.set(req, id);
    req.res?.cookie(sidName, id, { ...cookieBase, signed: true });
    return id;
  };

  const headerName = csrf.headerName.toLowerCase();
  const field = csrf.bodyField;

  /**
   * csrf.bodyField (opt-in): the token from a form-encoded body, for plain
   * HTML forms. Only a single string counts. With the default hpp guard a
   * repeated field arrives as its last value (which must still be a valid
   * token); if hpp lets it through as an array, it is refused.
   * JSON and multipart bodies are never read: scripts can send the header.
   */
  const fieldToken = (req: Request): string | undefined => {
    if (field === undefined || !req.is("application/x-www-form-urlencoded")) {
      return undefined;
    }
    const body: unknown = req.body;
    if (typeof body !== "object" || body === null || !Object.hasOwn(body, field)) return undefined;
    const value: unknown = (body as Record<string, unknown>)[field];
    return typeof value === "string" ? value : undefined;
  };
  const { doubleCsrfProtection, generateCsrfToken, invalidCsrfTokenError } = doubleCsrf({
    getSecret: () => secret,
    getSessionIdentifier:
      csrf.getSessionIdentifier === undefined
        ? anonymousId
        : sessionIdFrom(csrf.getSessionIdentifier),
    cookieName: `${cookies.prefix}${csrf.cookieName}`,
    cookieOptions: cookieBase,
    size: csrf.size,
    ignoredMethods: [...csrf.ignoredMethods],
    getCsrfTokenFromRequest: (req) => {
      const value = req.headers[headerName];
      if (typeof value === "string") return value;
      return fieldToken(req);
    },
    skipCsrfProtection: (req) => isIgnoredPath(req.path, csrf.ignorePaths),
  });

  const middleware: RequestHandler = function csrfProtection(req, res, next) {
    doubleCsrfProtection(req, res, (error?: unknown) => {
      if (error === undefined) {
        // The token is not form data: keep it out of the route's req.body.
        // Only form bodies: a JSON field of the same name is the app's data.
        if (
          field !== undefined &&
          req.is("application/x-www-form-urlencoded") &&
          typeof req.body === "object" &&
          req.body !== null
        ) {
          Reflect.deleteProperty(req.body as object, field);
        }
        next();
        return;
      }
      if (error === invalidCsrfTokenError) {
        logBlocked(ctx, req, "CSRF_INVALID");
        sendError(req, res, 403, "CSRF_INVALID", "Missing or invalid CSRF token.");
        return;
      }
      next(error);
    });
  };

  return {
    middleware,
    token: (req, res) => generateCsrfToken(req, res, { overwrite: false }),
  };
}
