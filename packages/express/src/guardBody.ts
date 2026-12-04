import type { Request, RequestHandler } from "express";
import { logBlocked, sendError, type WebsecContext } from "./context";
import {
  hasPrototypeKey,
  isDangerousKey,
  rejectUnwalkable,
  sanitizeString,
  sanitizeTree,
  walk,
} from "./sanitize";

/** Per-route switches. They can only turn checks OFF; config that is off stays off. */
export interface GuardBodyOptions {
  /** Block "__proto__" / "constructor.prototype" keys (default: sanitize.prototypeKeys.enabled). */
  prototypeKeys?: boolean;
  /** Block "$" / "." keys (default: sanitize.noSqlKeys.enabled). */
  noSqlKeys?: boolean;
  /** Clean HTML in strings (default: sanitize.html.enabled). */
  html?: boolean;
  /** Check multer-style file metadata (default: on when sanitize is on). */
  files?: boolean;
}

interface FileMeta {
  fieldname?: unknown;
  /** multer */
  originalname?: unknown;
  /** express-fileupload, formidable v1 */
  name?: unknown;
  /** formidable v2+ */
  originalFilename?: unknown;
}

/**
 * Characters a client-supplied file name must not contain, checked AFTER
 * NFKC normalization (which turns fullwidth "／" into "/" and similar):
 * - "/" "\" and look-alike slashes (U+2215, U+2044, U+29F8, U+FF0F, U+FF3C):
 *   directory separators, or look like one when the name is shown;
 * - ":" (Windows drive letters and NTFS alternate data streams);
 * - C0 and C1 control characters, including NUL (truncates names in C APIs);
 * - bidi controls (U+200E/F, U+202A-E, U+2066-9), which can make
 *   "invoice‮fdp.exe" display as "invoiceexe.pdf".
 */
const UNSAFE_FILE_CHARS =
  // eslint-disable-next-line no-control-regex -- control characters are exactly what we reject
  /[/\\:\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩∕⁄⧸／＼]/;
/** Names Windows reserves for devices, with or without an extension ("con.txt"). */
const WINDOWS_RESERVED = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?$/i;

/**
 * True when a client-supplied file name could escape its folder, address a
 * device or alternate stream, or disguise its real extension. This checks
 * the NAME only, as a safety net: never build a storage path from it; let
 * the upload library generate the stored file name.
 */
export function isUnsafeFileName(raw: string): boolean {
  const name = raw.normalize("NFKC");
  return (
    name === "" ||
    UNSAFE_FILE_CHARS.test(name) ||
    name.includes("..") ||
    /[. ]$/.test(name) ||
    WINDOWS_RESERVED.test(name)
  );
}

const isMeta = (value: unknown): value is FileMeta => typeof value === "object" && value !== null;

/**
 * Upload libraries put files in different places:
 * - multer: req.file (one), req.files (an array, or an object of arrays);
 * - express-fileupload / formidable: req.files is an object whose values
 *   are a file or an array of files.
 */
function fileMetadata(req: Request): FileMeta[] {
  const r = req as Request & { file?: unknown; files?: unknown };
  const found: unknown[] = [];
  if (r.file !== undefined) found.push(r.file);
  if (Array.isArray(r.files)) found.push(...(r.files as unknown[]));
  else if (isMeta(r.files)) {
    for (const entry of Object.values(r.files)) {
      if (Array.isArray(entry)) found.push(...(entry as unknown[]));
      else found.push(entry);
    }
  }
  return found.filter(isMeta);
}

/** Every client-supplied name a file object carries, whichever library made it. */
function clientNames(meta: FileMeta): string[] {
  return [meta.originalname, meta.name, meta.originalFilename].filter(
    (n): n is string => typeof n === "string",
  );
}

/** Raw binary bodies: Buffer, any typed array or DataView, ArrayBuffer. */
function isBinary(body: unknown): boolean {
  return Buffer.isBuffer(body) || ArrayBuffer.isView(body) || body instanceof ArrayBuffer;
}

/**
 * The global stack only checks bodies its own JSON and form parsers read.
 * Routes with their own parser (express.text(), express.raw(), multer, a
 * JSON parser for a vendor type) put guardBody() AFTER that parser:
 *
 *   app.post("/notes", express.text(), security.guardBody(), handler)
 *
 * It runs the same NoSQL-key and HTML checks on req.body, and checks the
 * NAMES of uploaded files (multer, express-fileupload and formidable
 * shapes; never file contents). Binary bodies (express.raw(): Buffer, typed
 * arrays, ArrayBuffer) can't be interpreted, so they are passed on untouched.
 */
export function createGuardBody(
  ctx: WebsecContext,
  options: GuardBodyOptions = {},
): RequestHandler {
  const s = ctx.config.sanitize;
  const noSqlOn = s.enabled && s.noSqlKeys.enabled && options.noSqlKeys !== false;
  const protoOn = s.enabled && s.prototypeKeys.enabled && options.prototypeKeys !== false;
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
        if (clientNames(meta).some(isUnsafeFileName)) {
          logBlocked(ctx, req, "BODY_REJECTED", { field: "file" });
          sendError(req, res, 400, "BODY_REJECTED", "Uploaded file name is not allowed.");
          return;
        }
      }
    }

    const body: unknown = req.body;
    if (isBinary(body)) {
      // Binary: never touched. Logged once at info (so logs don't flood), then at debug.
      if (!loggedBufferSkip) {
        loggedBufferSkip = true;
        ctx.logger.info(
          { path: req.path },
          "websec-kit: guardBody skipped a binary body (binary data is not checked)",
        );
      } else {
        ctx.logger.debug({ path: req.path }, "websec-kit: guardBody skipped a binary body");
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
      try {
        if (protoOn && hasPrototypeKey(body)) {
          logBlocked(ctx, req, "PROTOTYPE_KEY_BLOCKED");
          sendError(req, res, 400, "PROTOTYPE_KEY_BLOCKED", "Request contains a forbidden key.");
          return;
        }
        if (noSqlOn && walk(body, (_c, key) => isDangerousKey(key))) {
          logBlocked(ctx, req, "NOSQL_KEY_BLOCKED");
          sendError(req, res, 400, "NOSQL_KEY_BLOCKED", "Request contains a forbidden key.");
          return;
        }
        if (htmlOn) sanitizeTree(body);
      } catch (error) {
        rejectUnwalkable(ctx, req, res, next, error);
        return;
      }
    }
    next();
  };
}
