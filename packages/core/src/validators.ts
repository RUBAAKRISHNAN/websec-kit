import { isIP } from "node:net";

/*
 * Small, pure checks used by the zod schema. Keeping them here (instead of
 * inline regexes in schema.ts) makes each rule easy to test and explain.
 */

/**
 * Checks a CORS origin. Browsers send the Origin header as exactly
 * "scheme://host[:port]" with no path, so the allowlist must use that same
 * form or it will never match (or worse, match by accident).
 *
 * Only a lone "*" may contain a wildcard. Patterns like "https://*.example.com"
 * are rejected: the URL parser accepts "*" as a host character, but the
 * allowlist is exact-match only, and glob matching of origins is a common
 * source of bypasses (e.g. "https://evil-example.com").
 *
 * Returns `{ ok: true }` when valid. Otherwise `{ ok: false }` with a
 * `reason`, and a corrected `suggestion` when one can be worked out safely.
 */
export type OriginCheck =
  { ok: true } | { ok: false; reason: "wildcard" | "invalid"; suggestion?: string };

export function checkOrigin(value: string): OriginCheck {
  if (value === "*") return { ok: true };
  if (value.includes("*")) return { ok: false, reason: "wildcard" };
  const hasScheme = value.includes("://");
  const parsed = tryParseUrl(hasScheme ? value : `https://${value}`);
  if (!parsed || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) {
    return { ok: false, reason: "invalid" };
  }
  // `URL#origin` drops paths, query strings, credentials and default ports.
  if (parsed.origin === value) return { ok: true };
  // Only suggest a fix when the input has no whitespace (the URL parser
  // silently removes tabs and newlines) and the host looks like a real host
  // (so "null" doesn't become "https://null").
  const realHost =
    parsed.hostname === "localhost" ||
    parsed.hostname.includes(".") ||
    parsed.hostname.includes(":");
  if (/\s/.test(value) || !realHost) return { ok: false, reason: "invalid" };
  return { ok: false, reason: "invalid", suggestion: parsed.origin };
}

function tryParseUrl(value: string): URL | undefined {
  // URL.canParse avoids using exceptions for control flow.
  return URL.canParse(value) ? new URL(value) : undefined;
}

/** Hosts that only ever point at the developer's own machine. */
const LOCAL_HOSTNAMES = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** True for http(s) origins on localhost, 127.0.0.1 or [::1]. */
export function isLocalOrigin(origin: string): boolean {
  if (!URL.canParse(origin)) return false;
  return LOCAL_HOSTNAMES.has(new URL(origin).hostname);
}

/** Named subnets that Express's `trust proxy` setting understands. */
const PROXY_NAMES = new Set(["loopback", "linklocal", "uniquelocal"]);

/** True for an IP address, a CIDR subnet (e.g. 10.0.0.0/8) or an Express subnet name. */
export function isProxyEntry(value: string): boolean {
  if (PROXY_NAMES.has(value)) return true;
  const [address = "", prefix, ...rest] = value.split("/");
  if (rest.length > 0) return false;
  const version = isIP(address);
  if (version === 0) return false;
  if (prefix === undefined) return true;
  if (!/^\d{1,3}$/.test(prefix)) return false;
  const bits = Number(prefix);
  return bits <= (version === 4 ? 32 : 128);
}

/** Body size strings in the format body-parser accepts, e.g. "100kb" or "1MB". */
export const SIZE_PATTERN = /^(\d{1,9})(b|kb|mb)$/i;

/** Largest body limit we accept: bigger limits make memory exhaustion easy. */
export const MAX_BODY_BYTES = 100 * 1024 * 1024;

/** Converts a size string that matches SIZE_PATTERN into bytes. */
export function sizeToBytes(value: string): number {
  const match = SIZE_PATTERN.exec(value);
  if (!match) return Number.NaN;
  const [, amount = "0", unit = "b"] = match;
  const multiplier = { b: 1, kb: 1024, mb: 1024 * 1024 }[unit.toLowerCase() as "b" | "kb" | "mb"];
  return Number(amount) * multiplier;
}

/**
 * RFC 7230/6265 "token" characters. Used for cookie names and header names:
 * anything else (spaces, ";", "=", quotes) could break or inject headers.
 */
export const TOKEN_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/** A URL path like "/api/webhooks" or a prefix like "/api/*". */
export const PATH_PATTERN = /^\/[^\s?#*]*(\/\*)?$/;

/**
 * A cookie Path attribute: printable ASCII without ";" (RFC 6265).
 * A ";" would let the value add attributes, e.g. "/;Domain=evil.example".
 */
export const COOKIE_PATH_PATTERN = /^\/[\x21-\x3A\x3C-\x7E]*$/;

/** A cookie Domain attribute: a plain hostname, optionally with a leading dot. */
export const COOKIE_DOMAIN_PATTERN =
  /^\.?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

/**
 * One CSP source value, e.g. "'self'" or "https://cdn.example".
 * Spaces, ";" and "," would end the value early and let a config
 * value add extra directives to the header.
 */
export const CSP_SOURCE_PATTERN = /^[^\s;,]+$/;

/**
 * CSP keywords must be wrapped in single quotes. Unquoted, the browser
 * reads "self" as a HOST named "self", and helmet 8 throws at startup.
 */
const CSP_KEYWORDS = new Set([
  "self",
  "none",
  "unsafe-inline",
  "unsafe-eval",
  "unsafe-hashes",
  "strict-dynamic",
  "report-sample",
  "wasm-unsafe-eval",
  "inline-speculation-rules",
]);

/** True when a CSP source is a keyword, nonce or hash written without its quotes. */
export function isUnquotedCspKeyword(value: string): boolean {
  return CSP_KEYWORDS.has(value.toLowerCase()) || /^(nonce|sha256|sha384|sha512)-/i.test(value);
}

/**
 * CSP directives helmet 8 understands, in helmet's camelCase form. A fixed
 * list turns typos like "scriptsrc" into errors instead of a silently
 * ignored directive.
 */
export const CSP_DIRECTIVES = [
  "defaultSrc",
  "scriptSrc",
  "scriptSrcElem",
  "scriptSrcAttr",
  "styleSrc",
  "styleSrcElem",
  "styleSrcAttr",
  "imgSrc",
  "fontSrc",
  "connectSrc",
  "mediaSrc",
  "objectSrc",
  "frameSrc",
  "childSrc",
  "workerSrc",
  "manifestSrc",
  "fencedFrameSrc",
  "baseUri",
  "formAction",
  "frameAncestors",
  "sandbox",
  "upgradeInsecureRequests",
  "requireTrustedTypesFor",
  "trustedTypes",
  "reportUri",
  "reportTo",
] as const;
