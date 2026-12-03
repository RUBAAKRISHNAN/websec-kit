/*
 * The small part of the Trusted Types API we use, typed here so the package
 * needs no extra type dependency. In browsers without Trusted Types,
 * `trustedTypes` is missing and everything falls back to plain strings.
 */

/** A browser TrustedHTML value (or, in tests, anything the policy returns). */
export interface TrustedHTMLLike {
  toString(): string;
}

export interface TrustedTypePolicyLike {
  readonly name: string;
  createHTML(input: string): TrustedHTMLLike;
}

interface PolicyRules {
  createHTML: (input: string) => string;
  createScriptURL?: (input: string) => string;
}

interface TrustedTypesApi {
  createPolicy(name: string, rules: PolicyRules): TrustedTypePolicyLike;
}

/** The policy shape DOMPurify's TRUSTED_TYPES_POLICY option asks for. */
export interface InternalPolicy extends TrustedTypePolicyLike {
  createScriptURL(input: string): unknown;
}

/** window.trustedTypes, if this browser has it. */
export function trustedTypesApi(): TrustedTypesApi | undefined {
  const api = (globalThis as { trustedTypes?: unknown }).trustedTypes;
  if (
    typeof api === "object" &&
    api !== null &&
    typeof (api as TrustedTypesApi).createPolicy === "function"
  ) {
    return api as TrustedTypesApi;
  }
  return undefined;
}

export const INTERNAL_POLICY_NAME = "websec-sanitize";
let internal: InternalPolicy | null | undefined;

/**
 * The package's own pass-through ("identity") policy, created once. It is
 * used in exactly two places, both inside this package:
 * - DOMPurify parses its input with DOMParser, which is itself a Trusted
 *   Types sink; it needs a policy to do that (parsing into an inert
 *   document runs nothing);
 * - sanitizeToTrustedHTML() wraps HTML that sanitizeHtml() already cleaned.
 * It is never exported, so no other code can push raw strings through it.
 * Null without Trusted Types, or when the page's CSP doesn't allow the
 * name (remembered, so the browser reports the violation only once).
 */
export function internalPolicy(): InternalPolicy | null {
  if (internal !== undefined) return internal;
  const api = trustedTypesApi();
  try {
    internal =
      api === undefined
        ? null
        : (api.createPolicy(INTERNAL_POLICY_NAME, {
            createHTML: (input) => input,
            createScriptURL: (input) => input,
          }) as InternalPolicy);
  } catch {
    internal = null;
  }
  return internal;
}
