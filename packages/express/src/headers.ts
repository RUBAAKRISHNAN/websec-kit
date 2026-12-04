import type { IncomingMessage, ServerResponse } from "node:http";
import type { RequestHandler } from "express";
import helmet from "helmet";
import type { WebsecContext } from "./context";

type DirectiveValue = string | ((req: IncomingMessage, res: ServerResponse) => string);

/** Converts our CSP config into helmet's directives, dropping removed (null) ones. */
export function cspDirectives(
  ctx: WebsecContext,
  extra: Partial<Record<"scriptSrc" | "styleSrc", DirectiveValue>> = {},
): Record<string, DirectiveValue[]> {
  const result: Record<string, DirectiveValue[]> = {};
  const configured = ctx.config.headers.contentSecurityPolicy.directives;
  for (const [name, values] of Object.entries(configured)) {
    if (values !== null) result[name] = [...values];
  }
  for (const [name, value] of Object.entries(extra)) {
    // A nonce is added to the directive, or to a copy of default-src if the
    // directive is not set (browsers fall back to default-src).
    const base = result[name] ?? result["defaultSrc"] ?? [];
    result[name] = [...base, value];
  }
  return result;
}

/**
 * Formats the Permissions-Policy header (a structured-field dictionary):
 * [] -> camera=(), ["self"] -> camera=(self), ["*"] -> camera=*, origins are
 * quoted strings. Dropped (null) features are left out; "" means no header.
 * The schema already refused names and values that could break the syntax.
 */
export function permissionsPolicyHeader(
  features: Readonly<Record<string, readonly string[] | null>>,
): string {
  const parts: string[] = [];
  for (const [name, allow] of Object.entries(features)) {
    if (allow === null) continue;
    if (allow.length === 1 && allow[0] === "*") {
      parts.push(`${name}=*`);
      continue;
    }
    const items = allow.map((entry) => (entry === "self" ? "self" : `"${entry}"`));
    parts.push(`${name}=(${items.join(" ")})`);
  }
  return parts.join(", ");
}

/**
 * Step 2: security headers (helmet).
 *
 * WHY HERE: right after the request id and before anything that can end the
 * request (CORS, rate limit, body errors, CSRF), so even blocked and error
 * responses carry the headers.
 *
 * `useDefaults: false` because helmet's own CSP defaults are looser than ours
 * (for example `style-src https: 'unsafe-inline'`).
 */
export function createSecurityHeaders(ctx: WebsecContext): RequestHandler {
  const h = ctx.config.headers;
  const csp = h.contentSecurityPolicy;
  const middleware = helmet({
    contentSecurityPolicy: csp.enabled
      ? { useDefaults: false, directives: cspDirectives(ctx), reportOnly: csp.reportOnly }
      : false,
    strictTransportSecurity: h.strictTransportSecurity.enabled
      ? {
          maxAge: h.strictTransportSecurity.maxAge,
          includeSubDomains: h.strictTransportSecurity.includeSubDomains,
          preload: h.strictTransportSecurity.preload,
        }
      : false,
    xContentTypeOptions: h.xContentTypeOptions,
    xFrameOptions: h.xFrameOptions.enabled ? { action: h.xFrameOptions.action } : false,
    referrerPolicy: h.referrerPolicy.enabled ? { policy: h.referrerPolicy.policy } : false,
    crossOriginOpenerPolicy: { policy: h.crossOriginOpenerPolicy },
    crossOriginResourcePolicy: { policy: h.crossOriginResourcePolicy },
    // helmet's xPoweredBy: true means "remove the header"; ours means "keep it".
    xPoweredBy: !h.xPoweredBy,
  });
  // helmet has no Permissions-Policy, so it is built once here and set
  // before helmet runs (same place, so errors and 404s carry it too).
  const permissionsPolicy = h.permissionsPolicy.enabled
    ? permissionsPolicyHeader(h.permissionsPolicy.features)
    : "";
  return function securityHeaders(req, res, next) {
    if (permissionsPolicy !== "") res.setHeader("Permissions-Policy", permissionsPolicy);
    middleware(req, res, next);
  };
}
