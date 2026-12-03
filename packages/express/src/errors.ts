import type { ErrorRequestHandler, RequestHandler } from "express";
import { requestIdOf, sendError, type WebsecContext } from "./context";

interface HttpLikeError {
  status?: unknown;
  statusCode?: unknown;
  expose?: unknown;
  type?: unknown;
  message?: unknown;
}

function statusOf(error: unknown): number {
  if (typeof error !== "object" || error === null) return 500;
  const e = error as HttpLikeError;
  const status = typeof e.status === "number" ? e.status : e.statusCode;
  return typeof status === "number" && status >= 400 && status <= 599 ? status : 500;
}

/**
 * Step 10 (mounted by you, after all routes): one JSON error shape.
 * - Never sends a stack trace.
 * - 5xx: in strict mode the message is always "Internal server error"; the
 *   real error is logged with the request id so you can find it.
 * - 4xx errors marked safe to show (`expose: true`, e.g. from http-errors)
 *   keep their message. Body-parser errors get fixed, generic messages.
 */
export function createErrorHandler(ctx: WebsecContext): ErrorRequestHandler {
  return function errorHandler(error: unknown, req, res, next) {
    if (res.headersSent) {
      next(error);
      return;
    }
    const status = statusOf(error);
    const e = (typeof error === "object" && error !== null ? error : {}) as HttpLikeError;
    if (status === 413) {
      sendError(req, res, 413, "PAYLOAD_TOO_LARGE", "Request body is too large.");
      return;
    }
    if (status === 400 && e.type === "entity.parse.failed") {
      sendError(req, res, 400, "BAD_REQUEST", "Malformed request body.");
      return;
    }
    if (status === 415) {
      // body-parser puts the client's charset/encoding into this message.
      sendError(req, res, 415, "UNSUPPORTED_MEDIA_TYPE", "Unsupported content type or encoding.");
      return;
    }
    if (status < 500) {
      // body-parser errors carry a `type` and may quote client input: fixed text for those.
      const fromParser = typeof e.type === "string";
      const message =
        e.expose === true && !fromParser && typeof e.message === "string"
          ? e.message
          : "Bad request.";
      sendError(req, res, status, "REQUEST_ERROR", message);
      return;
    }
    ctx.logger.error(
      { err: safeErrorFields(error), requestId: requestIdOf(req) },
      "unhandled error",
    );
    const detail = error instanceof Error ? error.message : "Internal server error";
    sendError(
      req,
      res,
      status,
      "INTERNAL_ERROR",
      ctx.config.strict ? "Internal server error" : detail,
    );
  };
}

/**
 * Only name, message, code and stack go to the log. Library errors often
 * carry whole request configs (an HTTP client error holds its headers,
 * including Authorization), which must not be written to log files.
 */
function safeErrorFields(error: unknown): Record<string, unknown> {
  if (!(error instanceof Error))
    return { message: typeof error === "string" ? error : "Non-Error value thrown" };
  const code = (error as { code?: unknown }).code;
  return {
    type: error.name,
    message: error.message,
    ...(typeof code === "string" || typeof code === "number" ? { code } : {}),
    stack: error.stack,
  };
}

/** JSON 404 for requests no route handled. Mount after your routes, before errorHandler. */
export function createNotFound(): RequestHandler {
  return function notFound(req, res) {
    sendError(req, res, 404, "NOT_FOUND", "Not found.");
  };
}
