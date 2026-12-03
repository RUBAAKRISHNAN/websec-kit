/**
 * Safe URLs and links.
 *
 * Browsers are forgiving about URLs: "java\tscript:", " JAVASCRIPT:" and
 * "&#106;avascript:" (inside HTML) all run script. These helpers clean a URL
 * the way the browser's own URL parser would, then allow only the protocols
 * you list. Anything else becomes "about:blank", a harmless empty page.
 */

/** Protocols a link may use unless you narrow the list. */
export const DEFAULT_LINK_PROTOCOLS = ["http", "https", "mailto"] as const;

/** The most a caller may allow. Never javascript:, data:, vbscript:, file:... */
const ALLOWABLE_PROTOCOLS = new Set(["http", "https", "mailto", "tel"]);

export type LinkProtocol = "http" | "https" | "mailto" | "tel";

export interface SafeUrlOptions {
  /** Default: http, https and mailto. Only http, https, mailto and tel can be allowed. */
  allowedProtocols?: readonly LinkProtocol[];
  /** Base for relative URLs. Default: the page's URL, or http://localhost/ outside a browser. */
  base?: string;
}

/** What safeUrl() returns for anything it refuses. */
export const BLANK_URL = "about:blank";

function pageUrl(): string | undefined {
  const location = (globalThis as { location?: { href?: unknown } }).location;
  return typeof location?.href === "string" ? location.href : undefined;
}

/** The base relative URLs resolve against. */
export function defaultBase(base?: string): string {
  return base ?? pageUrl() ?? "http://localhost/";
}

/**
 * The WHATWG URL parser removes tab, CR and LF anywhere, and control
 * characters and spaces at both ends. We do the same, so "java\nscript:" is
 * seen exactly as the browser sees it.
 */
function stripLikeBrowser(value: string): string {
  // eslint-disable-next-line no-control-regex -- these are the characters browsers ignore
  return value.replace(/[\t\n\r]/g, "").replace(/^[\u0000- ]+|[\u0000- ]+$/g, "");
}

/**
 * Decodes the HTML character references that attackers use to hide a scheme
 * ("&#106;", "&#x6A;", "&colon;", "&Tab;", "&NewLine;"). Used only for the
 * CHECK: if the decoded form is dangerous, the URL is refused.
 */
function decodeHiddenCharacters(value: string): string {
  return value
    .replace(/&#x([0-9a-f]+);?/gi, (_m, hex: string) => fromCodePoint(Number.parseInt(hex, 16)))
    .replace(/&#(\d+);?/g, (_m, dec: string) => fromCodePoint(Number.parseInt(dec, 10)))
    .replace(/&colon;?/gi, ":")
    .replace(/&tab;?/gi, "\t")
    .replace(/&newline;?/gi, "\n");
}

function fromCodePoint(code: number): string {
  return Number.isInteger(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
}

function allowedSet(options: SafeUrlOptions): Set<string> {
  const requested = options.allowedProtocols ?? DEFAULT_LINK_PROTOCOLS;
  return new Set(requested.map((p) => p.toLowerCase()).filter((p) => ALLOWABLE_PROTOCOLS.has(p)));
}

function protocolAllowed(candidate: string, allowed: Set<string>, base: string): boolean {
  // eslint-disable-next-line no-control-regex -- any control character left after stripping is suspicious
  if (/[\u0000-\u001f\u007f]/.test(candidate)) return false;
  try {
    const parsed = new URL(candidate, base);
    return allowed.has(parsed.protocol.slice(0, -1).toLowerCase());
  } catch {
    return false;
  }
}

/**
 * Returns the URL (cleaned of the characters browsers ignore) if its
 * protocol is allowed, otherwise "about:blank". Relative ("/a", "a?b") and
 * protocol-relative ("//cdn.example") URLs take the page's protocol.
 * Never throws: non-strings give "about:blank".
 */
export function safeUrl(url: unknown, options: SafeUrlOptions = {}): string {
  if (typeof url !== "string" && !(url instanceof URL)) return BLANK_URL;
  const cleaned = stripLikeBrowser(String(url));
  if (cleaned === "") return BLANK_URL;
  const allowed = allowedSet(options);
  const base = defaultBase(options.base);
  // Base URLs that are themselves not http(s) (e.g. about:blank in an iframe) can't resolve relatives safely.
  const decoded = stripLikeBrowser(decodeHiddenCharacters(cleaned));
  if (!protocolAllowed(cleaned, allowed, base) || !protocolAllowed(decoded, allowed, base)) {
    return BLANK_URL;
  }
  return cleaned;
}

export interface SafeLinkOptions extends SafeUrlOptions {
  /** Open in a new tab (target="_blank"). */
  newTab?: boolean;
}

export interface SafeLinkProps {
  href: string;
  rel: "noopener noreferrer";
  target?: "_blank";
}

/**
 * Props for a link in React, Vue, Svelte...: `<a {...safeLinkProps(url)}>`.
 * rel="noopener noreferrer" is always set, so a page opened in a new tab
 * can't control ours through window.opener and doesn't learn our URL.
 */
export function safeLinkProps(url: unknown, options: SafeLinkOptions = {}): SafeLinkProps {
  const props: SafeLinkProps = { href: safeUrl(url, options), rel: "noopener noreferrer" };
  if (options.newTab === true) props.target = "_blank";
  return props;
}

/** True when `url` (relative URLs included) has the same origin as `base` (default: the page). */
export function isSameOrigin(url: unknown, base?: string): boolean {
  if (typeof url !== "string" && !(url instanceof URL)) return false;
  try {
    const reference = defaultBase(base);
    return new URL(String(url), reference).origin === new URL(reference).origin;
  } catch {
    return false;
  }
}
