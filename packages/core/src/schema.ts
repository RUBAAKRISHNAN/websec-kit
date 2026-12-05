import type { IncomingMessage } from "node:http";
import * as z from "zod";
import {
  checkOrigin,
  COOKIE_DOMAIN_PATTERN,
  COOKIE_PATH_PATTERN,
  CSP_DIRECTIVES,
  CSP_SOURCE_PATTERN,
  isProxyEntry,
  isUnquotedCspKeyword,
  MAX_BODY_BYTES,
  PATH_PATTERN,
  SIZE_PATTERN,
  sizeToBytes,
  TOKEN_PATTERN,
} from "./validators";

/*
 * The zod schema is the single source of truth for websec-kit's config.
 * TypeScript types are derived from it with `z.infer` (see types.ts), so the
 * compile-time types and the runtime checks can never drift apart.
 *
 * Every object uses `z.strictObject`: an unknown key is an error, not
 * silently ignored. A typo like `crossOriginOpenerPolcy` would otherwise
 * leave a protection at a value the developer did not intend.
 *
 * Option names follow the upstream packages' real option names (helmet 8,
 * express-rate-limit 8, csrf-csrf 4, hpp, pino 10), so Phase 2 can pass them
 * straight through.
 */

// ---- Reusable building blocks -------------------------------------------

const enabled = z.boolean();
const positiveInt = z.number().int().positive();
const nonNegativeInt = z.number().int().nonnegative();
// `abort: true` stops further checks on an empty string, so the user sees
// one clear "must not be empty" instead of a second, confusing format error.
const nonEmpty = z.string().min(1, { error: "must not be empty", abort: true });

const token = (what: string) =>
  nonEmpty.regex(TOKEN_PATTERN, {
    error: `must be a valid ${what} (letters, digits and !#$%&'*+-.^_\`|~ only, no spaces or ";")`,
  });

const httpMethod = z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

// Time windows feed setTimeout, which overflows above 2^31-1 ms (~24.8 days).
const windowMs = positiveInt.max(2_147_483_647, {
  error: "must be at most 2147483647 (about 24 days)",
});

const bodySize = z
  .string()
  .regex(SIZE_PATTERN, { error: 'must be a size like "100kb", "1mb" or "512b"', abort: true })
  .refine((value) => sizeToBytes(value) <= MAX_BODY_BYTES, {
    error: "must be at most 100mb (larger limits make memory-exhaustion attacks easy)",
  });

// ---- headers (helmet) ---------------------------------------------------

const cspSource = nonEmpty
  .regex(CSP_SOURCE_PATTERN, {
    error: 'must be one CSP source such as "\'self\'"; spaces, ";" and "," are not allowed',
    abort: true,
  })
  .refine((value) => !isUnquotedCspKeyword(value), {
    error: (issue) =>
      `CSP keywords, nonces and hashes need single quotes: use "'${String(issue.input)}'"`,
  });

// Every directive is optional; a value of `null` removes it (helmet's rule).
// default-src is the fallback for most others, so it can never be removed.
const cspDirectives = z
  .partialRecord(z.enum(CSP_DIRECTIVES), z.array(cspSource).nullable())
  .superRefine((directives, ctx) => {
    if (directives.defaultSrc === null) {
      ctx.addIssue({
        code: "custom",
        path: ["defaultSrc"],
        message: "defaultSrc cannot be removed; it is the fallback for most other directives.",
      });
    }
  });

// Permissions-Policy: a feature name ("camera", "xr-spatial-tracking") maps
// to its allowlist. [] = "()" (off everywhere), ["self"] = this origin only,
// ["*"] = every origin, "https://host[:port]" = that origin. null drops the
// feature from the header. The patterns keep values that could break the
// header (quotes, commas, spaces) out.
const PERMISSIONS_FEATURE_PATTERN = /^[a-z][a-z0-9-]*$/;
const PERMISSIONS_ORIGIN_PATTERN = /^https:\/\/[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/;
const permissionsAllowEntry = z.union([
  z.literal("self"),
  z.literal("*"),
  z.string().regex(PERMISSIONS_ORIGIN_PATTERN, {
    error: 'must be "self", "*" or an origin such as "https://example.com" (no path)',
  }),
]);
const permissionsAllowlist = z
  .array(permissionsAllowEntry)
  .refine((list) => !list.includes("*") || list.length === 1, {
    error: '"*" already allows every origin; use it alone',
  })
  .nullable();

const headersSchema = z.strictObject({
  enabled,
  contentSecurityPolicy: z.strictObject({
    enabled,
    reportOnly: z.boolean(),
    directives: cspDirectives,
  }),
  strictTransportSecurity: z.strictObject({
    enabled,
    maxAge: nonNegativeInt,
    includeSubDomains: z.boolean(),
    preload: z.boolean(),
  }),
  xContentTypeOptions: z.boolean(),
  xFrameOptions: z.strictObject({ enabled, action: z.enum(["deny", "sameorigin"]) }),
  referrerPolicy: z.strictObject({
    enabled,
    policy: z.enum([
      "no-referrer",
      "no-referrer-when-downgrade",
      "same-origin",
      "origin",
      "strict-origin",
      "origin-when-cross-origin",
      "strict-origin-when-cross-origin",
      "unsafe-url",
    ]),
  }),
  crossOriginOpenerPolicy: z.enum([
    "same-origin",
    "same-origin-allow-popups",
    "noopener-allow-popups",
    "unsafe-none",
  ]),
  crossOriginResourcePolicy: z.enum(["same-origin", "same-site", "cross-origin"]),
  permissionsPolicy: z.strictObject({
    enabled,
    // Names are checked here rather than in the key schema, so the error
    // names the bad key and says what a valid one looks like.
    features: z.record(z.string(), permissionsAllowlist).superRefine((features, ctx) => {
      for (const name of Object.keys(features)) {
        if (!PERMISSIONS_FEATURE_PATTERN.test(name)) {
          ctx.addIssue({
            code: "custom",
            path: [name],
            message: 'feature names are lowercase words joined by "-", such as "camera"',
          });
        }
      }
    }),
  }),
  // true = keep the X-Powered-By header. false (default) = remove it.
  xPoweredBy: z.boolean(),
});

// ---- cors ---------------------------------------------------------------

const origin = z.string().superRefine((value, ctx) => {
  const result = checkOrigin(value);
  if (result.ok) return;
  // JSON.stringify quotes and escapes the value, so a value containing a
  // newline can't add fake lines to the error message.
  const shown = JSON.stringify(value);
  let message: string;
  if (result.reason === "wildcard") {
    message = `${shown} uses a wildcard. Origins are exact matches only: list each origin, e.g. "https://app.example.com".`;
  } else if (result.suggestion === undefined) {
    message = `${shown} is not a valid origin. Use a full origin like "https://example.com".`;
  } else {
    message = `${shown} is not a full origin. Use ${JSON.stringify(result.suggestion)}.`;
  }
  ctx.addIssue({ code: "custom", message });
});

const corsSchema = z
  .strictObject({
    enabled,
    origins: z.array(origin),
    credentials: z.boolean(),
    methods: z.array(httpMethod),
    allowedHeaders: z.array(token("header name")),
    maxAge: nonNegativeInt,
  })
  .superRefine((cors, ctx) => {
    // Browsers refuse "*" with credentials anyway; allowing it in config
    // usually means someone will "fix" it by reflecting any origin, which
    // would let every website make logged-in requests.
    if (!cors.origins.includes("*")) return;
    if (cors.credentials) {
      ctx.addIssue({
        code: "custom",
        path: ["origins"],
        message: '"*" cannot be used with credentials: true. List the exact origins instead.',
      });
    } else if (cors.origins.length > 1) {
      // "*" already allows everything, so mixing it with exact origins is
      // almost always a mistake that hides how open the API really is.
      ctx.addIssue({
        code: "custom",
        path: ["origins"],
        message: '"*" allows every origin, so it cannot be mixed with other origins.',
      });
    }
  });

// ---- rateLimit (express-rate-limit) -------------------------------------

// What to do when a shared store (e.g. Redis) fails: let the request through
// without limiting ("allow"), or refuse it with 503 ("block").
const onStoreError = z.enum(["allow", "block"]);

const limiter = z.strictObject({ enabled, windowMs, limit: positiveInt, onStoreError });

/**
 * The parts of an express-rate-limit Store that websec-kit relies on. Written
 * here (not imported) so core has no dependency on express-rate-limit.
 */
export interface RateLimitStoreLike {
  increment: (key: string) => unknown;
  decrement: (key: string) => unknown;
  resetKey: (key: string) => unknown;
  init?: (options: never) => unknown;
  get?: (key: string) => unknown;
  resetAll?: () => unknown;
  shutdown?: () => unknown;
  localKeys?: boolean;
  prefix?: string;
}

/** What websec-kit passes to the store factory, once per limiter. */
export interface RateLimitStoreContext {
  /** Which limiter the store is for. */
  readonly name: "global" | "auth";
  /** A key prefix unique to that limiter, e.g. "websec:auth:". */
  readonly prefix: string;
  /** The limiter's window, for stores that set expiry themselves. */
  readonly windowMs: number;
}

/**
 * A FUNCTION that returns a new store. express-rate-limit refuses to share
 * one store object between two limiters, so websec-kit asks for a new one
 * per limiter (global and auth), each with its own key prefix.
 */
export type RateLimitStoreFactory = (context: RateLimitStoreContext) => RateLimitStoreLike;

const rateLimitSchema = z.strictObject({
  enabled,
  global: limiter.extend({
    // Optional, none by default: requests for which this returns exactly
    // true are not counted (e.g. static assets). Everything else stays
    // limited. There is deliberately no skip for the auth limiter.
    skip: z
      .custom<(req: IncomingMessage) => boolean>((value) => typeof value === "function", {
        error: "must be a function (req) => boolean, e.g. (req) => req.url.startsWith(\"/assets/\")",
      })
      .optional(),
  }),
  authRoutes: limiter.extend({ skipSuccessfulRequests: z.boolean() }),
  standardHeaders: z.union([z.boolean(), z.enum(["draft-6", "draft-7", "draft-8"])]),
  legacyHeaders: z.boolean(),
  // Optional shared store (Redis, Memcached...) so several server instances
  // share one count. Without it, counts are per process.
  store: z
    .custom<RateLimitStoreFactory>((value) => typeof value === "function", {
      error:
        "must be a function that returns a store, e.g. ({ prefix }) => new RedisStore({ sendCommand, prefix }). " +
        "express-rate-limit needs a separate store object for each limiter, so pass a factory, not a store.",
    })
    .optional(),
});

// ---- bodyLimit (express.json / express.urlencoded) ----------------------

const bodyLimitSchema = z.strictObject({ enabled, json: bodySize, urlencoded: bodySize });

// ---- cookies ------------------------------------------------------------

const cookiesSchema = z
  .strictObject({
    httpOnly: z.boolean(),
    // "auto" = true in production, false in development (see resolveConfig).
    secure: z.union([z.boolean(), z.literal("auto")]),
    sameSite: z.enum(["lax", "strict", "none"]),
    // Use the "__Host-" name prefix whenever the browser rules allow it.
    hostPrefix: z.boolean(),
    // No ";" in path or domain: it would let the value inject extra cookie
    // attributes, e.g. path "/;Domain=evil.example".
    path: nonEmpty.regex(COOKIE_PATH_PATTERN, {
      error: 'must start with "/" and contain no spaces or ";"',
    }),
    domain: nonEmpty
      .regex(COOKIE_DOMAIN_PATTERN, { error: 'must be a hostname like "example.com"' })
      .optional(),
    maxAge: positiveInt,
  })
  .superRefine((cookies, ctx) => {
    if (cookies.sameSite === "none" && cookies.secure === false) {
      ctx.addIssue({
        code: "custom",
        path: ["sameSite"],
        message: 'sameSite "none" requires secure cookies (browsers reject it otherwise).',
      });
    }
  });

// ---- csrf (csrf-csrf) ---------------------------------------------------

const csrfSchema = z.strictObject({
  enabled,
  cookieName: token("cookie name"),
  headerName: token("header name"),
  // Only safe (read-only) methods may skip CSRF. Allowing POST or DELETE
  // here would switch CSRF protection off for the requests that need it;
  // use ignorePaths for specific token-authenticated routes instead.
  ignoredMethods: z.array(
    z.enum(["GET", "HEAD", "OPTIONS"], {
      error: (issue) =>
        `only GET, HEAD and OPTIONS can skip CSRF (received ${JSON.stringify(issue.input)}). Use csrf.ignorePaths for token-authenticated routes.`,
    }),
  ),
  // Routes authenticated by an API token (not cookies) cannot be forged
  // cross-site, so they may skip CSRF. Exact path or "/prefix/*".
  ignorePaths: z.array(
    z
      .string()
      .regex(PATH_PATTERN, {
        error: 'must be a path like "/api/webhooks" or "/api/*"',
        abort: true,
      })
      // "/", "/*" or "//..." would exempt the whole site (or be ambiguous);
      // to switch CSRF off everywhere, use csrf.enabled: false explicitly.
      .refine((path) => path !== "/" && path !== "/*" && !path.includes("//"), {
        error: 'must name specific routes; "/" and "/*" would switch CSRF off for the whole site',
      }),
  ),
  size: z.number().int().min(16).max(128),
  // Optional, off by default: also read the token from this field of a
  // form-encoded body, for plain HTML forms (they cannot send a header).
  // The header still wins when both are present.
  bodyField: z
    .string()
    .regex(/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/, {
      error: 'must be a form field name like "_csrf" (letters, digits, "_" or "-", at most 64)',
      abort: true,
    })
    .refine((name) => !["__proto__", "constructor", "prototype"].includes(name), {
      error: "must not be __proto__, constructor or prototype",
    })
    .optional(),
  // Optional: return the app's real session id so CSRF tokens are bound to
  // the logged-in session. Without it, websec-kit uses an anonymous,
  // signed per-browser id cookie (see the express package docs).
  getSessionIdentifier: z
    .custom<(req: IncomingMessage) => string>((value) => typeof value === "function", {
      error: "must be a function (req) => string",
    })
    .optional(),
});

// ---- sanitize -----------------------------------------------------------

const sanitizeSchema = z.strictObject({
  enabled,
  html: z.strictObject({ enabled }),
  noSqlKeys: z.strictObject({ enabled }),
  prototypeKeys: z.strictObject({ enabled }),
  hpp: z.strictObject({ enabled, whitelist: z.array(nonEmpty) }),
});

// ---- validation ---------------------------------------------------------

const validationSchema = z.strictObject({
  stripUnknown: z.boolean(),
  exposeIssues: z.boolean(),
});

// ---- logging (pino) -----------------------------------------------------

const loggingSchema = z.strictObject({
  enabled,
  level: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]),
  redact: z.array(nonEmpty),
  requestIdHeader: token("header name"),
  trustRequestIdHeader: z.boolean(),
  logBlocked: z.boolean(),
  // Optional: an existing pino logger to reuse instead of creating one.
  logger: z
    .custom<LoggerLike>(isLoggerLike, {
      error: "must be a pino logger (an object with info, warn, error and child methods)",
    })
    .optional(),
});

/** The parts of a pino logger websec-kit relies on. */
export interface LoggerLike {
  info: (...args: never[]) => unknown;
  warn: (...args: never[]) => unknown;
  error: (...args: never[]) => unknown;
  child: (...args: never[]) => unknown;
}

function isLoggerLike(value: unknown): value is LoggerLike {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return ["info", "warn", "error", "child"].every((name) => typeof candidate[name] === "function");
}

// ---- trustProxy (Express "trust proxy") ---------------------------------

const trustProxySchema = z.union(
  [
    z.boolean(),
    nonNegativeInt,
    z.array(
      z.string().refine(isProxyEntry, {
        error:
          'must be an IP, a CIDR subnet like "10.0.0.0/8", or "loopback"/"linklocal"/"uniquelocal"',
      }),
    ),
  ],
  {
    error: "must be false, true, a number of proxy hops (0 or more), or a list of IPs/subnets",
  },
);

// ---- env ----------------------------------------------------------------

const envSchema = z.strictObject({
  enabled,
  // UPPER_SNAKE_CASE only. Besides being the convention, this rules out
  // names like "__proto__", "constructor" or "toJSON" that collide with
  // built-in object properties.
  requiredSecrets: z.array(
    nonEmpty.regex(/^[A-Z_][A-Z0-9_]*$/, {
      error: 'must be an UPPER_SNAKE_CASE environment variable name like "SESSION_SECRET"',
    }),
  ),
  minSecretLength: positiveInt,
});

// ---- access (requireOwner) ---------------------------------------------

const accessSchema = z.strictObject({
  // What a request for a resource that does not exist gets. 404 is honest;
  // 403 hides whether an id exists at all (stops id enumeration).
  missingResourceStatus: z.union([z.literal(404), z.literal(403)]),
});

// ---- passwords (argon2id) -----------------------------------------------

const passwordsSchema = z.strictObject({
  // KiB of memory per hash. OWASP's argon2id minimum is 19456 (19 MiB).
  memoryCost: z
    .number()
    .int()
    .min(19_456, { error: "must be at least 19456 (OWASP minimum)" })
    .max(4_194_304),
  // Iterations. OWASP pairs 19 MiB with 2 iterations.
  timeCost: z.number().int().min(2, { error: "must be at least 2 (OWASP minimum)" }).max(20),
  parallelism: z.number().int().min(1).max(16),
  // Longest password accepted, in UTF-8 bytes. Stops attackers from sending
  // megabyte passwords to make hashing slow.
  maxLength: z.number().int().min(64).max(4096),
});

// ---- jwt (jose) ---------------------------------------------------------

const jwtSchema = z.strictObject({
  // HMAC only: the key is JWT_SECRET. One algorithm, so a token signed with
  // any other algorithm (or "none") is rejected.
  algorithm: z.enum(["HS256", "HS384", "HS512"]),
  // jose time span, e.g. "15m", "1h", "7d".
  expiresIn: z.string().regex(/^\d+\s?(s|sec|secs|m|min|mins|h|hr|hrs|d|day|days|w|week|weeks)$/, {
    error: 'must be a time span like "15m", "1h" or "7d"',
  }),
  issuer: nonEmpty.optional(),
  audience: nonEmpty.optional(),
  // Allowed clock difference between servers, in seconds.
  clockToleranceSec: z.number().int().min(0).max(300),
});

// ---- The whole config ---------------------------------------------------

export const websecConfigSchema = z.strictObject({
  headers: headersSchema,
  cors: corsSchema,
  rateLimit: rateLimitSchema,
  bodyLimit: bodyLimitSchema,
  cookies: cookiesSchema,
  csrf: csrfSchema,
  sanitize: sanitizeSchema,
  validation: validationSchema,
  logging: loggingSchema,
  trustProxy: trustProxySchema,
  env: envSchema,
  access: accessSchema,
  passwords: passwordsSchema,
  jwt: jwtSchema,
});
