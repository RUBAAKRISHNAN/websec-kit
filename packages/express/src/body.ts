import express, { type RequestHandler } from "express";
import type { WebsecContext } from "./context";

/**
 * Step 5: body parsers with size limits.
 *
 * WHY HERE: after the cheap checks (headers, CORS, rate limit) and before
 * everything that reads the body (sanitizers, CSRF form fields, routes).
 * Oversized bodies fail with 413 through the error handler.
 */
export function createBodyParsers(ctx: WebsecContext): RequestHandler[] {
  const { json, urlencoded } = ctx.config.bodyLimit;
  const jsonParser = express.json({ limit: json });
  // extended: false = no nested objects from form fields, a smaller attack surface.
  const formParser = express.urlencoded({ limit: urlencoded, extended: false });
  // Renamed (not wrapped) so the stack shows readable step names.
  return [named(jsonParser, "jsonBody"), named(formParser, "urlencodedBody")];
}

function named(fn: RequestHandler, name: string): RequestHandler {
  Object.defineProperty(fn, "name", { value: name });
  return fn;
}
