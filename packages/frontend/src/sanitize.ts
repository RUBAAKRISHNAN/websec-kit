import type { Config } from "dompurify";
import { purifier } from "./purify";
import { BLANK_URL, safeUrl, type LinkProtocol } from "./url";
import { internalPolicy, type TrustedHTMLLike } from "./trustedTypes";

/*
 * HTML sanitizing with DOMPurify.
 *
 * Only for rendering HTML that came from users (comments, rich-text posts).
 * Plain text never needs this: put it in the page as text (textContent,
 * React/Vue {text}) and the browser escapes it.
 */

export type SanitizeProfile = "text" | "basic" | "rich";

export interface SanitizeOptions {
  /** "text": no tags at all; "basic" (default): simple formatting, links and lists; "rich": adds headings, images and tables. */
  profile?: SanitizeProfile;
  /** Replaces the profile's tag list. Only tags from the documented maximum are honoured. */
  allowedTags?: readonly string[];
  /** Replaces the profile's attribute list. Only attributes from the documented maximum are honoured. */
  allowedAttributes?: readonly string[];
  /** Link protocols. Default http, https, mailto. Only http, https, mailto and tel can be allowed. */
  allowedLinkProtocols?: readonly LinkProtocol[];
}

const BASIC_TAGS = [
  "b",
  "i",
  "em",
  "strong",
  "u",
  "s",
  "p",
  "br",
  "ul",
  "ol",
  "li",
  "a",
  "blockquote",
  "code",
  "pre",
];
const RICH_TAGS = [
  ...BASIC_TAGS,
  ...[
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "img",
    "span",
    "sub",
    "sup",
    "del",
    "ins",
    "mark",
    "small",
  ],
  ...["table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption"],
];
/** Every tag a caller can ask for. Anything else is ignored. */
const MAX_TAGS = new Set([
  ...RICH_TAGS,
  ...[
    "abbr",
    "cite",
    "q",
    "dl",
    "dt",
    "dd",
    "kbd",
    "samp",
    "var",
    "time",
    "figure",
    "figcaption",
    "details",
    "summary",
  ],
]);

const BASIC_ATTRIBUTES = ["href", "title", "target"];
const RICH_ATTRIBUTES = [
  ...BASIC_ATTRIBUTES,
  "src",
  "alt",
  "width",
  "height",
  "colspan",
  "rowspan",
];
/** Every attribute a caller can ask for. No on*, style, id, name, class, srcset, srcdoc... */
const MAX_ATTRIBUTES = new Set([...RICH_ATTRIBUTES, "cite", "datetime", "lang", "dir", "open"]);

/**
 * Never allowed, whatever the options say. Listed explicitly (on top of the
 * allowlist) as a second fence: script and plugin hosts, frames, forms,
 * styles, <base>/<meta>/<link>, and the SVG/MathML namespaces where most
 * mutation-XSS tricks live.
 */
const FORBIDDEN_TAGS = [
  ...["script", "iframe", "frame", "frameset", "object", "embed", "applet", "portal"],
  ...["form", "input", "button", "textarea", "select", "option", "fieldset"],
  ...[
    "style",
    "link",
    "meta",
    "base",
    "template",
    "noscript",
    "noembed",
    "noframes",
    "xmp",
    "plaintext",
  ],
  ...["svg", "math", "foreignobject", "annotation-xml"],
];
const FORBIDDEN_ATTRIBUTES = [
  "style",
  "srcset",
  "srcdoc",
  "formaction",
  "action",
  "xlink:href",
  "background",
  "ping",
];

const PROFILE_TAGS: Record<SanitizeProfile, readonly string[]> = {
  text: [],
  basic: BASIC_TAGS,
  rich: RICH_TAGS,
};
const PROFILE_ATTRIBUTES: Record<SanitizeProfile, readonly string[]> = {
  text: [],
  basic: BASIC_ATTRIBUTES,
  rich: RICH_ATTRIBUTES,
};

/** Images may only load over http(s): no data: or javascript: sources. */
const IMAGE_PROTOCOLS: readonly LinkProtocol[] = ["http", "https"];

interface ElementLike {
  tagName: string;
  getAttribute(name: string): string | null;
  setAttribute(name: string, value: string): void;
  removeAttribute(name: string): void;
  hasAttribute(name: string): boolean;
}

/**
 * Options may come from untyped JS or from JSON, so every field is checked:
 * a list that isn't an array is ignored (the profile's list is used), and
 * items that aren't strings are dropped.
 */
function stringList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value
    .filter((item): item is string => typeof item === "string")
    .map((item) => item.toLowerCase());
}

/** An unknown profile name falls back to the STRICTEST profile, never the widest. */
function profileOf(value: unknown): SanitizeProfile {
  if (value === undefined) return "basic";
  return typeof value === "string" && Object.hasOwn(PROFILE_TAGS, value)
    ? (value as SanitizeProfile)
    : "text";
}

/** Turns options into a DOMPurify config that can never be wider than our maximums. */
function buildConfig(options: SanitizeOptions) {
  const policy = internalPolicy();
  const profile = profileOf(options.profile);
  const askedTags = stringList(options.allowedTags);
  const tags = (askedTags ?? [...PROFILE_TAGS[profile]]).filter((t) => MAX_TAGS.has(t));
  const attributes = (
    stringList(options.allowedAttributes) ?? [...PROFILE_ATTRIBUTES[profile]]
  ).filter((a) => MAX_ATTRIBUTES.has(a) && !a.startsWith("on"));
  const protocols = (
    (stringList(options.allowedLinkProtocols) ?? ["http", "https", "mailto"]) as LinkProtocol[]
  ).filter((p) => ["http", "https", "mailto", "tel"].includes(p));
  return {
    protocols,
    config: {
      ALLOWED_TAGS: profile === "text" && askedTags === undefined ? [] : tags,
      ALLOWED_ATTR: attributes,
      FORBID_TAGS: FORBIDDEN_TAGS,
      FORBID_ATTR: FORBIDDEN_ATTRIBUTES,
      // Allowed: the listed protocols, or a relative URL (no scheme at all).
      ALLOWED_URI_REGEXP: new RegExp(
        `^(?:(?:${protocols.join("|")}):|[^a-z]|[a-z+.-]+(?:[^a-z+.:-]|$))`,
        "i",
      ),
      ALLOW_DATA_ATTR: false,
      ALLOW_ARIA_ATTR: false,
      ALLOW_UNKNOWN_PROTOCOLS: false,
      ALLOW_SELF_CLOSE_IN_ATTR: false,
      KEEP_CONTENT: true,
      RETURN_TRUSTED_TYPE: false,
      // Under `require-trusted-types-for 'script'` DOMPurify needs a policy
      // just to parse the input. Give it ours, so the CSP only has to allow
      // "websec-sanitize" (not DOMPurify's own "dompurify" policy).
      // (Our structural policy type stands in for the DOM lib's TrustedTypePolicy.)
      ...(policy === null
        ? {}
        : {
            TRUSTED_TYPES_POLICY: policy as unknown as NonNullable<Config["TRUSTED_TYPES_POLICY"]>,
          }),
    },
  };
}

/**
 * Runs after DOMPurify has cleaned each element's attributes:
 * - every href/src is checked again with safeUrl (a second, independent check);
 * - links get rel="noopener noreferrer", and target only if it is "_blank".
 */
function linkHook(protocols: readonly LinkProtocol[]) {
  return (node: unknown): void => {
    const el = node as ElementLike;
    if (typeof el.getAttribute !== "function") return;
    const href = el.getAttribute("href");
    if (href !== null && safeUrl(href, { allowedProtocols: protocols }) === BLANK_URL) {
      el.removeAttribute("href");
    }
    const src = el.getAttribute("src");
    if (src !== null && safeUrl(src, { allowedProtocols: IMAGE_PROTOCOLS }) === BLANK_URL) {
      el.removeAttribute("src");
    }
    if (el.tagName.toLowerCase() === "a") {
      if (el.hasAttribute("target") && el.getAttribute("target") !== "_blank")
        el.removeAttribute("target");
      el.setAttribute("rel", "noopener noreferrer");
    }
  };
}

/**
 * Returns `dirty` as safe HTML: scripts, event handlers, styles, forms,
 * frames, SVG/MathML and dangerous URLs removed; links get
 * rel="noopener noreferrer". Never throws: anything that isn't a string
 * (null, undefined, numbers, objects) gives "".
 */
export function sanitizeHtml(dirty: unknown, options?: SanitizeOptions | null): string {
  if (typeof dirty !== "string" || dirty === "") return "";
  let purify;
  let hook: ((node: unknown) => void) | undefined;
  try {
    // No usable DOM (e.g. a web worker): refuse rather than return the input.
    purify = purifier();
    if (purify === undefined) return "";
    const { config, protocols } = buildConfig(options ?? {});
    hook = linkHook(protocols);
    // Our instance is private (see purify.ts); the hook is still added per
    // call because it depends on this call's protocols. sanitize() is
    // synchronous, so nothing else runs before it is removed.
    purify.addHook("afterSanitizeAttributes", hook);
    return purify.sanitize(dirty, config);
  } catch {
    return "";
  } finally {
    if (hook !== undefined) purify?.removeHook("afterSanitizeAttributes", hook);
  }
}

/**
 * Like sanitizeHtml(), but returns a Trusted Types `TrustedHTML` when the
 * browser supports Trusted Types (so it can go into innerHTML under
 * `require-trusted-types-for 'script'`), and a plain string otherwise.
 * The policy behind it is private to this package (see internalPolicy());
 * here it only wraps HTML that sanitizeHtml() already cleaned.
 */
export function sanitizeToTrustedHTML(
  dirty: unknown,
  options?: SanitizeOptions | null,
): TrustedHTMLLike | string {
  const clean = sanitizeHtml(dirty, options);
  // Without Trusted Types, or when the CSP refused our policy, return the
  // (already sanitized) string; under an enforced policy the browser then
  // refuses it at the sink, which is the safe outcome.
  const policy = internalPolicy();
  return policy === null ? clean : policy.createHTML(clean);
}
