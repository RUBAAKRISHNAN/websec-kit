/**
 * @websec-kit/frontend: browser-side helpers that pair with websec-kit.
 *
 * - sanitizeHtml / sanitizeToTrustedHTML   render user-supplied HTML safely
 * - safeUrl / safeLinkProps / isSameOrigin  links that can't run script
 * - createSecureFetch / secureFetch        fetch with CSRF and cookie rules
 * - safeStorage / createSafeStorage        preferences only, never tokens
 * - getCspNonce / createTrustedTypesPolicy CSP helpers
 *
 * Importing this package runs nothing of its own: every helper creates its
 * state on first use.
 */
export {
  sanitizeHtml,
  sanitizeToTrustedHTML,
  type SanitizeOptions,
  type SanitizeProfile,
} from "./sanitize";
export {
  BLANK_URL,
  DEFAULT_LINK_PROTOCOLS,
  isSameOrigin,
  safeLinkProps,
  safeUrl,
  type LinkProtocol,
  type SafeLinkOptions,
  type SafeLinkProps,
  type SafeUrlOptions,
} from "./url";
export {
  createSecureFetch,
  secureFetch,
  SecureFetchError,
  type SecureFetch,
  type SecureFetchOptions,
} from "./fetch";
export { createSafeStorage, safeStorage, SafeStorageError, type SafeStorage } from "./storage";
export { createTrustedTypesPolicy, getCspNonce } from "./csp";
export type { TrustedHTMLLike, TrustedTypePolicyLike } from "./trustedTypes";
