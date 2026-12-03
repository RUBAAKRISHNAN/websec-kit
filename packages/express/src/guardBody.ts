import type { Request, RequestHandler } from "express";
import { logBlocked, sendError, type WebsecContext } from "./context";
import { isDangerousKey, sanitizeString, sanitizeTree, walk } from "./sanitize";

/** Per-route switches. They can only turn checks OFF; config that is off stays off. */
export interface GuardBodyOptions {
  /** Block "$" / "." keys (default: sanitize.noSqlKeys.enabled). */
  noSqlKeys?: boolean;
  /** Clean HTML in strings (default: sanitize.html.enabled). */
  html?: boolean;
  /** Check multer-style file metadata (default: on when sanitize is on). */
  files?: boolean;
}

interface FileMeta {
  fieldname?: unknown;
  originalname?: unknown;
}

/**
 * A file name that tries to leave its folder or hide its real extension:
 * "/" or "\" (directories), "..", NUL and other control characters.
 */
// eslint-disable-next-line no-control-regex -- control characters are exactly what we reject
const UNSAFE_FILE_NAME = /[/\\\u0000-\u001f\u007f]|\.\./;

/** multer puts one file on req.file and many on req.files (an array, or an object of arrays). */
function fileMetadata(req: Request): FileMeta[] {
  const r = req as Request & { file?: unknown; files?: unknown };
  const found: unknown[] = [];
  if (r.file !== undefined) found.push(r.file);
  if (Array.isArray(r.files)) found.push(...(r.files as unknown[]));
  else if (typeof r.files === "object" && r.files !== null) {
    for (const list of Object.values(r.files)) {
      if (Array.isArray(list)) found.push(...(list as unknown[]));
    }
  }
  return found.filter((f): f is FileMeta => typeof f === "object" && f !== null);
}

/**
 * The global stack only checks bodies its own JSON and form parsers read.
 * Routes with their own parser (express.text(), express.raw(), multer, a
 * JSON parser for a vendor type) put guardBody() AFTER that parser:
 *
 *   app.post("/notes", express.text(), security.guardBody(), handler)
 *
 * It runs the same NoSQL-key and HTML checks on req.body, and checks
 * multer file NAMES (never file contents). Buffers (express.raw()) are
 * binary data we can't interpret, so they are passed on untouched.
 */
export function createGuardBody(
  ctx: WebsecContext,
  options: GuardBodyOptions = {},
): RequestHandler {
  const s = ctx.config.sanitize;
  const noSqlOn = s.enabled && s.noSqlKeys.enabled && options.noSqlKeys !== false;
  const htmlOn = s.enabled && s.html.enabled && options.html !== false;
  const filesOn = s.enabled && options.files !== false;
  let loggedBufferSkip = false;

  return function guardBody(req, res, next) {
    if (filesOn) {
      for (const meta of fileMetadata(req)) {
        if (noSqlOn && typeof meta.fieldname === "string" && isDangerousKey(meta.fieldname)) {
          logBlocked(ctx, req, "NOSQL_KEY_BLOCKED", { field: "file" });
          sendError(req, res, 400, "NOSQL_KEY_BLOCKED", "Request contains a forbidden key.");
          return;
        }
        if (typeof meta.originalname === "string" && UNSAFE_FILE_NAME.test(meta.originalname)) {
          logBlocked(ctx, req, "BODY_REJECTED", { field: "file" });
          sendError(req, res, 400, "BODY_REJECTED", "Uploaded file name is not allowed.");
          return;
        }
      }
    }

    const body: unknown = req.body;
    if (Buffer.isBuffer(body)) {
      // Binary: never touched. Logged once at info (so logs don't flood), then at debug.
      if (!loggedBufferSkip) {
        loggedBufferSkip = true;
        ctx.logger.info(
          { path: req.path },
          "websec-kit: guardBody skipped a Buffer body (binary data is not checked)",
        );
      } else {
        ctx.logger.debug({ path: req.path }, "websec-kit: guardBody skipped a Buffer body");
      }
      next();
      return;
    }
    if (typeof body === "string") {
      if (htmlOn) req.body = sanitizeString(body);
      next();
      return;
    }
    if (typeof body === "object" && body !== null) {
      if (noSqlOn && walk(body, (_c, key) => isDangerousKey(key))) {
        logBlocked(ctx, req, "NOSQL_KEY_BLOCKED");
        sendError(req, res, 400, "NOSQL_KEY_BLOCKED", "Request contains a forbidden key.");
        return;
      }
      if (htmlOn) sanitizeTree(body);
    }
    next();
  };
}
