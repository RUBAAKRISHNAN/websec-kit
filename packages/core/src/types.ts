import type * as z from "zod";
import type { LoggerLike, RateLimitStoreFactory, websecConfigSchema } from "./schema";

/** Values used as-is, never made partial or read-only (functions, loggers). */
type Leaf = ((...args: never[]) => unknown) | LoggerLike | RateLimitStoreFactory;

/*
 * All config types come from the zod schema with `z.infer`. Never write
 * these shapes by hand: the schema is the single source of truth.
 */

/** The complete config shape, with every option present (what the defaults look like). */
export type WebsecConfig = z.infer<typeof websecConfigSchema>;

export type HeadersConfig = WebsecConfig["headers"];
export type CorsConfig = WebsecConfig["cors"];
export type RateLimitConfig = WebsecConfig["rateLimit"];
export type BodyLimitConfig = WebsecConfig["bodyLimit"];
export type CookiesConfig = WebsecConfig["cookies"];
export type CsrfConfig = WebsecConfig["csrf"];
export type SanitizeConfig = WebsecConfig["sanitize"];
export type ValidationConfig = WebsecConfig["validation"];
export type LoggingConfig = WebsecConfig["logging"];
export type TrustProxyConfig = WebsecConfig["trustProxy"];
export type EnvConfig = WebsecConfig["env"];
export type AccessConfig = WebsecConfig["access"];
export type PasswordsConfig = WebsecConfig["passwords"];
export type JwtConfig = WebsecConfig["jwt"];

/**
 * Every property optional, at every level. Arrays stay whole because the
 * merge replaces arrays rather than merging them item by item.
 * `| undefined` is explicit because the repo uses exactOptionalPropertyTypes.
 */
export type DeepPartial<T> = T extends Leaf
  ? T
  : T extends readonly (infer U)[]
    ? readonly U[]
    : T extends object
      ? { [K in keyof T]?: DeepPartial<T[K]> | undefined }
      : T;

/** Read-only at every level, matching the frozen object resolveConfig returns. */
export type DeepReadonly<T> = T extends Leaf
  ? T
  : T extends readonly (infer U)[]
    ? readonly DeepReadonly<U>[]
    : T extends object
      ? { readonly [K in keyof T]: DeepReadonly<T[K]> }
      : T;

/** What a user writes: any subset of the full config. */
export type WebsecUserConfig = DeepPartial<WebsecConfig>;

/** Environment variables, e.g. `process.env`. */
export type EnvSource = Readonly<Record<string, string | undefined>>;

export interface ResolveOptions {
  /** Where to read NODE_ENV and secrets from. Defaults to `process.env`. */
  env?: EnvSource;
  /** Where development warnings go. Defaults to `console.warn`. */
  warn?: (message: string) => void;
}

/**
 * The config after resolveConfig(): validated, environment rules applied,
 * and frozen. Differences from WebsecConfig:
 * - `cookies.secure` is a real boolean (no more "auto"),
 * - `cookies.prefix` says whether cookie names get "__Host-",
 * - `strict` and `secrets` are added.
 */
export type ResolvedWebsecConfig = DeepReadonly<
  Omit<WebsecConfig, "cookies"> & {
    cookies: Omit<CookiesConfig, "secure"> & { secure: boolean; prefix: "__Host-" | "" };
    strict: boolean;
  }
> & {
  /**
   * Secret values by name. Not enumerable and printed as "[REDACTED]" by
   * JSON.stringify and console.log, so a logged config never leaks them.
   */
  readonly secrets: Readonly<Record<string, string>>;
};
