/**
 * websec-kit for Express.
 *
 *   const security = websec();      // checks config + secrets at startup
 *   app.use(security);              // steps 1-8, in a fixed order
 *   // ... your routes ...
 *   app.use(security.notFound());   // JSON 404
 *   app.use(security.errorHandler()); // last: safe JSON errors
 *
 * Or `websec.protect(app, (app) => { routes })`, which does all of that.
 */
import type { ResolveOptions, WebsecUserConfig } from "@websec-kit/core";
import type { Express } from "express";
import { createInstance, type WebsecHelpers, type WebsecStack } from "./instance";
import { useJwtSettings } from "./jwt";
import { usePasswordSettings } from "./passwords";

let defaultInstance: WebsecStack | undefined;

function instance(): WebsecStack {
  if (defaultInstance === undefined) {
    throw new Error(
      "websec-kit: Call websec() first, then use websec.authLimiter() and the other helpers.",
    );
  }
  return defaultInstance;
}

type StaticHelpers = Omit<WebsecHelpers, "context">;

export interface Websec extends StaticHelpers {
  (config?: WebsecUserConfig, options?: ResolveOptions): WebsecStack;
  /**
   * websec() + your routes + notFound() + errorHandler(), in the right order,
   * so the error handler can't be forgotten or mounted too early.
   */
  protect(
    app: Express,
    routes: (app: Express, security: WebsecStack) => void,
    config?: WebsecUserConfig,
    options?: ResolveOptions,
  ): WebsecStack;
}

const create = (config?: WebsecUserConfig, options?: ResolveOptions): WebsecStack => {
  const stack = createInstance(config, options);
  // The latest websec() call becomes the default for the static helpers
  // (websec.authLimiter(), hashPassword, signToken, ...).
  defaultInstance = stack;
  const { config: resolved } = stack.context;
  usePasswordSettings(resolved.passwords);
  useJwtSettings(resolved.jwt, resolved.secrets["JWT_SECRET"]);
  return stack;
};

const statics: StaticHelpers & Pick<Websec, "protect"> = {
  authLimiter: () => instance().authLimiter(),
  validate: (schemas) => instance().validate(schemas),
  requireAuth: (verify) => instance().requireAuth(verify),
  requireOwner: (getOwnerId) => instance().requireOwner(getOwnerId),
  guardParams: () => instance().guardParams(),
  guardBody: (options) => instance().guardBody(options),
  secureCookie: (res, name, value, options) => instance().secureCookie(res, name, value, options),
  cspNonce: () => instance().cspNonce(),
  csrfToken: (req, res) => instance().csrfToken(req, res),
  csrfRoute: () => instance().csrfRoute(),
  notFound: () => instance().notFound(),
  errorHandler: () => instance().errorHandler(),
  protect: (app, routes, config, options) => {
    const security = create(config, options);
    // Express's fallback error page shows stacks unless its env is "production".
    if (security.context.config.strict) app.set("env", "production");
    app.use(security);
    routes(app, security);
    app.use(security.notFound());
    app.use(security.errorHandler());
    return security;
  },
};

export const websec: Websec = Object.assign(create, statics);
export default websec;

/** The config websec() accepts: every field optional, secure defaults for the rest. */
export type { WebsecUserConfig } from "@websec-kit/core";
export type { WebsecHelpers, WebsecStack } from "./instance";
export type { WebsecContext } from "./context";
export type { SecureCookieOptions } from "./cookies";
export type { GuardBodyOptions } from "./guardBody";
export type { OwnerLookup, VerifyFn, WebsecUser } from "./access";
export type { StandardSchemaV1, ValidationIssue, ValidationSchemas } from "./validate";
export { hashPassword, needsRehash, PasswordError, verifyPassword } from "./passwords";
export { signToken, TokenError, verifyToken } from "./jwt";
