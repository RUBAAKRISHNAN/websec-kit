import type { RequestHandler, Response } from "express";
import cookieParser from "cookie-parser";
import type { WebsecContext } from "./context";

export interface SecureCookieOptions {
  httpOnly?: boolean;
  sameSite?: "lax" | "strict" | "none";
  maxAge?: number;
  path?: string;
  domain?: string;
}

/**
 * Step 6: cookie-parser.
 *
 * WHY HERE: CSRF (next step) reads its cookies from `req.cookies`. The
 * CSRF_SECRET signs the anonymous browser-id cookie used by CSRF, so it can't
 * be forged or swapped.
 */
export function createCookieParser(ctx: WebsecContext): RequestHandler {
  const secret = ctx.config.secrets["CSRF_SECRET"];
  const middleware = secret === undefined ? cookieParser() : cookieParser(secret);
  return function cookies(req, res, next) {
    middleware(req, res, next);
  };
}

/**
 * Sets a cookie with the config's safe defaults: HttpOnly, Secure in strict
 * mode, SameSite, and the "__Host-" prefix whenever the browser rules allow
 * it (Secure, Path=/, no Domain). Returns the final cookie name.
 */
export function setSecureCookie(
  ctx: WebsecContext,
  res: Response,
  name: string,
  value: string,
  options: SecureCookieOptions = {},
): string {
  const c = ctx.config.cookies;
  const secure = c.secure;
  const sameSite = options.sameSite ?? c.sameSite;
  if (sameSite === "none" && !secure) {
    throw new Error('websec-kit: sameSite "none" needs secure cookies.');
  }
  const path = options.path ?? c.path;
  const domain = options.domain ?? c.domain;
  const prefixed = c.hostPrefix && secure && path === "/" && domain === undefined;
  const finalName = prefixed ? `__Host-${name}` : name;
  res.cookie(finalName, value, {
    httpOnly: options.httpOnly ?? c.httpOnly,
    secure,
    sameSite,
    path,
    maxAge: options.maxAge ?? c.maxAge,
    ...(domain === undefined ? {} : { domain }),
  });
  // A shared cache that stored this response would replay its Set-Cookie
  // (someone's session or identity) to other visitors. The app can still set
  // its own Cache-Control afterwards.
  res.set("Cache-Control", "no-store");
  return finalName;
}
