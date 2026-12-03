import { sanitizeHtml, type SanitizeOptions } from "./sanitize";
import { trustedTypesApi, type TrustedTypePolicyLike } from "./trustedTypes";

/**
 * The CSP nonce the server put in the page, for scripts or styles you add
 * at runtime (`el.nonce = getCspNonce()`). The server renders it with
 * websec-kit's `security.cspNonce()`:
 *
 *   <meta name="csp-nonce" content="<%= nonce %>">
 *
 * (or `<html data-csp-nonce="<%= nonce %>">`). Returns "" if there is none
 * or outside a browser.
 */
export function getCspNonce(): string {
  const doc = (globalThis as { document?: Document }).document;
  if (doc === undefined) return "";
  const meta = doc.querySelector('meta[name="csp-nonce"]')?.getAttribute("content");
  if (typeof meta === "string" && meta !== "") return meta;
  const data = doc.documentElement.dataset["cspNonce"];
  if (typeof data === "string" && data !== "") return data;
  // Browsers hide the nonce ATTRIBUTE of scripts, but the .nonce property still works.
  const script = doc.currentScript as HTMLScriptElement | null;
  return script?.nonce ?? "";
}

const policies = new Map<string, { policy: TrustedTypePolicyLike; key: string }>();

/**
 * A Trusted Types policy whose createHTML() runs sanitizeHtml(). With
 * `require-trusted-types-for 'script'` in your CSP, the browser refuses raw
 * strings in innerHTML, so `el.innerHTML = policy.createHTML(userHtml)` is
 * the only way in, and it is always sanitized.
 *
 * Returns null where Trusted Types isn't supported, or when the browser
 * refuses to create the policy (your CSP `trusted-types` list doesn't name
 * it, or other code already took the name). Then use sanitizeHtml()
 * directly; under an enforced policy the browser blocks raw strings anyway.
 *
 * Calling it again with the same name AND the same options returns the
 * same policy (browsers refuse to create a name twice). The same name with
 * different options throws, rather than silently handing back a policy that
 * sanitizes differently from what the caller asked for.
 */
export function createTrustedTypesPolicy(
  name = "websec",
  options?: SanitizeOptions | null,
): TrustedTypePolicyLike | null {
  const key = JSON.stringify(options ?? {});
  const existing = policies.get(name);
  if (existing !== undefined) {
    if (existing.key !== key) {
      throw new TypeError(
        `createTrustedTypesPolicy: a policy named "${name}" already exists with different options. Use another name for different sanitize options.`,
      );
    }
    return existing.policy;
  }
  const api = trustedTypesApi();
  if (api === undefined) return null;
  // Copy the options now, so later changes to the caller's object can't
  // change what this policy allows.
  const frozen: SanitizeOptions = JSON.parse(key) as SanitizeOptions;
  let policy: TrustedTypePolicyLike;
  try {
    policy = api.createPolicy(name, {
      createHTML: (input: string) => sanitizeHtml(input, frozen),
    });
  } catch {
    return null;
  }
  policies.set(name, { policy, key });
  return policy;
}
