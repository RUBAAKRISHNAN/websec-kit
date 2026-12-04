import type { ResolvedWebsecConfig } from "@websec-kit/core";
import type { Request, Response } from "express";
import type { Logger } from "pino";

/** Everything a middleware needs: the frozen config and the logger. */
export interface WebsecContext {
  readonly config: ResolvedWebsecConfig;
  readonly logger: Logger;
}

/** Why a request was blocked. Each block is logged once with one of these. */
export type BlockReason =
  | "RATE_LIMITED"
  | "CSRF_INVALID"
  | "VALIDATION_FAILED"
  | "CORS_BLOCKED"
  | "NOSQL_KEY_BLOCKED"
  | "PROTOTYPE_KEY_BLOCKED"
  | "AUTH_REQUIRED"
  | "FORBIDDEN_OWNER"
  | "BODY_REJECTED";

/** The path without the query string: query strings often carry tokens. */
export function pathOf(req: { originalUrl?: string; url?: string }): string {
  const url = req.originalUrl ?? req.url ?? "";
  const end = url.search(/[?#]/);
  return end === -1 ? url : url.slice(0, end);
}

/** The request id set by the requestContext step (pino-http). */
export function requestIdOf(req: Request): string {
  const id: unknown = req.id;
  return typeof id === "string" || typeof id === "number" ? String(id) : "";
}

/**
 * Logs a blocked request exactly once, with only safe fields: never the
 * body, never the query string. The logger's redaction rules still apply.
 */
export function logBlocked(
  ctx: WebsecContext,
  req: Request,
  reason: BlockReason,
  extra: Record<string, unknown> = {},
): void {
  const { logging } = ctx.config;
  if (!logging.enabled || !logging.logBlocked) return;
  ctx.logger.warn(
    {
      reason,
      requestId: requestIdOf(req),
      ip: req.ip,
      method: req.method,
      path: pathOf(req),
      ...extra,
    },
    "request blocked",
  );
}

/** The single JSON error shape every websec-kit response uses. */
export interface ErrorBody {
  error: {
    code: string;
    message: string;
    requestId: string;
    issues?: unknown[];
  };
}

export function sendError(
  req: Request,
  res: Response,
  status: number,
  code: string,
  message: string,
  extra: { issues?: unknown[] } = {},
): void {
  const body: ErrorBody = { error: { code, message, requestId: requestIdOf(req), ...extra } };
  // An error describes one request (it carries its id); no browser or shared
  // cache may keep it, and a cached 403/404 would outlive the fix.
  res.set("Cache-Control", "no-store");
  res.status(status).json(body);
}
