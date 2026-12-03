import type { Request, RequestHandler } from "express";
import { logBlocked, sendError, type WebsecContext } from "./context";

/** The minimum a user object needs: an id to compare ownership with. */
export interface WebsecUser {
  id: string | number;
  [key: string]: unknown;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace -- Express's own extension point for req types
  namespace Express {
    interface Request {
      /** Set by websec.requireAuth() for authenticated requests. */
      user?: WebsecUser;
    }
  }
}

type MaybePromise<T> = T | Promise<T>;

/**
 * Only strings and finite numbers count as ids. Anything else (objects,
 * arrays) would turn into "[object Object]" or "7" when compared as text,
 * letting different values look equal.
 */
function isId(value: unknown): value is string | number {
  return (
    (typeof value === "string" && value !== "") ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

function isUser(value: unknown): value is WebsecUser {
  return typeof value === "object" && value !== null && isId((value as { id?: unknown }).id);
}
export type VerifyFn = (req: Request) => MaybePromise<WebsecUser | null | undefined>;
export type OwnerLookup = (req: Request) => MaybePromise<string | number | null | undefined>;

/**
 * A thin hook around YOUR authentication: verifyFn checks the request (a
 * session, a token...) and returns the user or null. Any error counts as
 * "not authenticated" and its details are never sent to the client.
 */
export function createRequireAuth(ctx: WebsecContext, verify: VerifyFn): RequestHandler {
  return function requireAuth(req, res, next) {
    Promise.resolve()
      .then(() => verify(req))
      .catch(() => null)
      .then((user) => {
        if (!isUser(user)) {
          logBlocked(ctx, req, "AUTH_REQUIRED");
          sendError(req, res, 401, "AUTH_REQUIRED", "Authentication required.");
          return;
        }
        req.user = user;
        next();
      }, next);
  };
}

/**
 * Broken access control is the #1 web risk (OWASP A01). This helper compares
 * the owner of the requested resource with req.user.id and returns 403 on a
 * mismatch. It only protects the routes you put it on: every route that
 * reads or changes user data still needs it (or an equivalent check).
 */
export function createRequireOwner(ctx: WebsecContext, getOwnerId: OwnerLookup): RequestHandler {
  const missingStatus = ctx.config.access.missingResourceStatus;
  return function requireOwner(req, res, next) {
    const user = req.user;
    if (user === undefined) {
      logBlocked(ctx, req, "AUTH_REQUIRED");
      sendError(req, res, 401, "AUTH_REQUIRED", "Authentication required.");
      return;
    }
    Promise.resolve()
      .then(() => getOwnerId(req))
      .then((ownerId) => {
        if (ownerId === null || ownerId === undefined) {
          if (missingStatus === 404) {
            sendError(req, res, 404, "NOT_FOUND", "Not found.");
          } else {
            logBlocked(ctx, req, "FORBIDDEN_OWNER");
            sendError(req, res, 403, "FORBIDDEN_OWNER", "You do not have access to this resource.");
          }
          return;
        }
        // 7 and "7" match (databases differ in id types); nothing else is coerced.
        if (!isId(ownerId) || !isId(user.id) || String(ownerId) !== String(user.id)) {
          logBlocked(ctx, req, "FORBIDDEN_OWNER");
          sendError(req, res, 403, "FORBIDDEN_OWNER", "You do not have access to this resource.");
          return;
        }
        next();
      })
      // Lookup failures go to the error handler: a generic 500, details logged.
      .catch(next);
  };
}
