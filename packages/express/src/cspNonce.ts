import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { RequestHandler } from "express";
import helmet from "helmet";
import { cspDirectives } from "./headers";
import type { WebsecContext } from "./context";

/**
 * Per-route CSP nonce for pages that need an inline <script> or <style>.
 * Puts 16 random bytes (base64url, 22 characters) in `res.locals.nonce` and
 * re-sends the CSP header with `'nonce-…'` added to script-src and style-src,
 * for this response only. Use it in a template: <script nonce="<%= nonce %>">.
 *
 * A nonce must be unpredictable and new on every response, otherwise an
 * attacker who can inject markup could reuse it.
 */
export function createCspNonce(ctx: WebsecContext): RequestHandler {
  const csp = ctx.config.headers.contentSecurityPolicy;
  // helmet calls this with Node's raw response; Express adds `locals` to it.
  const nonceSource = (_req: IncomingMessage, res: ServerResponse): string => {
    const locals = (res as ServerResponse & { locals?: Record<string, unknown> }).locals;
    const nonce = locals?.["nonce"];
    return `'nonce-${typeof nonce === "string" ? nonce : ""}'`;
  };
  const policy = helmet.contentSecurityPolicy({
    useDefaults: false,
    directives: cspDirectives(ctx, { scriptSrc: nonceSource, styleSrc: nonceSource }),
    reportOnly: csp.reportOnly,
  });
  return function cspNonce(req, res, next) {
    res.locals["nonce"] = randomBytes(16).toString("base64url");
    if (!ctx.config.headers.enabled || !csp.enabled) {
      next();
      return;
    }
    policy(req, res, next);
  };
}
