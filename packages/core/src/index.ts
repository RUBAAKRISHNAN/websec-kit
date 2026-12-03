/**
 * @websec-kit/core: the config layer shared by every websec-kit package.
 *
 * - `defaults`        strict, frozen defaults
 * - `resolveConfig`   merge + validate + environment rules -> frozen config
 * - `deepMerge`       the merge used by resolveConfig (exported for tests and tools)
 * - `websecConfigSchema` the zod schema everything is derived from
 */
export { defaults } from "./defaults";
export { formatPath, WebsecConfigError, type ConfigIssue } from "./errors";
export { deepFreeze, deepMerge, isPlainObject } from "./merge";
export { resolveConfig } from "./resolveConfig";
export {
  websecConfigSchema,
  type LoggerLike,
  type RateLimitStoreContext,
  type RateLimitStoreFactory,
  type RateLimitStoreLike,
} from "./schema";
export type {
  AccessConfig,
  BodyLimitConfig,
  CookiesConfig,
  CorsConfig,
  CsrfConfig,
  DeepPartial,
  DeepReadonly,
  EnvConfig,
  EnvSource,
  HeadersConfig,
  JwtConfig,
  LoggingConfig,
  PasswordsConfig,
  RateLimitConfig,
  ResolvedWebsecConfig,
  ResolveOptions,
  SanitizeConfig,
  TrustProxyConfig,
  ValidationConfig,
  WebsecConfig,
  WebsecUserConfig,
} from "./types";
