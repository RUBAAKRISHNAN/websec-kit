import { deepFreeze } from "./merge";
import type { WebsecConfig } from "./types";

/*
 * Secure-by-default values. With zero config, `app.use(websec())` uses
 * exactly these. Users can only loosen them by writing an explicit
 * override. Each value has a comment saying WHY it was chosen.
 */

const FIFTEEN_MINUTES = 15 * 60 * 1000;

export const defaults: WebsecConfig = deepFreeze<WebsecConfig>({
  headers: {
    enabled: true,
    contentSecurityPolicy: {
      enabled: true,
      // Report-only would log violations but block nothing.
      reportOnly: false,
      directives: {
        // Load everything from our own origin unless a directive says otherwise.
        defaultSrc: ["'self'"],
        // No inline or third-party scripts: the main defence-in-depth against XSS.
        scriptSrc: ["'self'"],
        // No inline event handlers like onclick="...": a classic XSS payload shape.
        scriptSrcAttr: ["'none'"],
        // Same for styles (inline styles can leak data via CSS selectors).
        styleSrc: ["'self'"],
        // data: URLs are common for small images and cannot run script.
        imgSrc: ["'self'", "data:"],
        // Plugins (<object>, <embed>) are an old, risky attack surface.
        objectSrc: ["'none'"],
        // Stops an injected <base> tag from redirecting every relative URL.
        baseUri: ["'self'"],
        // No site may frame us: blocks clickjacking (modern form of X-Frame-Options).
        frameAncestors: ["'none'"],
        // Forms may only submit to our own origin, so injected forms can't send data away.
        formAction: ["'self'"],
        // Upgrade any stray http:// sub-resource to https://.
        upgradeInsecureRequests: [],
      },
    },
    strictTransportSecurity: {
      enabled: true,
      // One year: the value browsers and the HSTS preload list expect.
      maxAge: 31_536_000,
      // Subdomains are a common way around HSTS if left out.
      includeSubDomains: true,
      // Preloading is hard to undo, so it stays an explicit opt-in.
      preload: false,
    },
    // "nosniff": browsers must not guess a file's type (stops uploads running as script).
    xContentTypeOptions: true,
    // Legacy clickjacking protection for browsers without frame-ancestors.
    xFrameOptions: { enabled: true, action: "deny" },
    // Never send our URLs (which may contain tokens or IDs) to other sites.
    referrerPolicy: { enabled: true, policy: "no-referrer" },
    // Isolates our window from pages we open or that open us (Spectre, tabnabbing).
    crossOriginOpenerPolicy: "same-origin",
    // Other origins may not embed our resources (stops cross-site data reads).
    crossOriginResourcePolicy: "same-origin",
    // Permissions-Policy: powerful browser features most sites never use are
    // turned off for this page and every frame in it. Re-enable one with,
    // for example, features: { geolocation: ["self"] }.
    permissionsPolicy: {
      enabled: true,
      features: {
        accelerometer: [],
        "ambient-light-sensor": [],
        bluetooth: [],
        camera: [],
        "display-capture": [],
        geolocation: [],
        gyroscope: [],
        hid: [],
        "idle-detection": [],
        magnetometer: [],
        microphone: [],
        midi: [],
        payment: [],
        "screen-wake-lock": [],
        serial: [],
        usb: [],
        "xr-spatial-tracking": [],
      },
    },
    // Hides "X-Powered-By: Express" so attackers learn less about the stack.
    xPoweredBy: false,
  },

  cors: {
    enabled: true,
    // Empty: no cross-origin requests are allowed until you list origins.
    origins: [],
    // Cookies are not sent cross-origin unless you opt in.
    credentials: false,
    methods: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
    // Only what a typical JSON + CSRF app needs.
    allowedHeaders: ["Content-Type", "X-CSRF-Token"],
    // Browsers may cache a preflight answer for 10 minutes.
    maxAge: 600,
  },

  rateLimit: {
    enabled: true,
    // 100 requests per 15 minutes per IP: slows scraping and brute force,
    // fine for normal browsing of an API-backed page.
    // If a shared store fails, keep the site up: requests pass unlimited (logged).
    global: { enabled: true, windowMs: FIFTEEN_MINUTES, limit: 100, onStoreError: "allow" },
    authRoutes: {
      enabled: true,
      // 5 login/signup/reset attempts per 15 minutes: blocks password guessing.
      windowMs: FIFTEEN_MINUTES,
      limit: 5,
      // Successful logins still count, so an attacker can't reset the counter
      // by logging into their own account between guesses.
      skipSuccessfulRequests: false,
      // If a shared store fails, refuse logins (503) rather than allow
      // unlimited password guessing.
      onStoreError: "block",
    },
    // The current IETF draft: one combined "RateLimit" header.
    standardHeaders: "draft-8",
    // The old X-RateLimit-* headers are non-standard; leave them off.
    legacyHeaders: false,
  },

  bodyLimit: {
    enabled: true,
    // 100kb is plenty for JSON forms and stops memory-exhaustion payloads.
    json: "100kb",
    urlencoded: "100kb",
  },

  cookies: {
    // JavaScript can't read the cookie, so XSS can't steal it.
    httpOnly: true,
    // HTTPS-only in production; relaxed on plain-http localhost in development.
    secure: "auto",
    // Not sent on cross-site POSTs (CSRF defence) but keeps normal links working.
    sameSite: "lax",
    // "__Host-" forces Secure, Path=/ and no Domain, so subdomains can't overwrite it.
    hostPrefix: true,
    path: "/",
    // Two hours: limits how long a stolen cookie is useful.
    maxAge: 2 * 60 * 60 * 1000,
  },

  csrf: {
    enabled: true,
    // Gets the "__Host-" prefix automatically when the cookie rules allow it.
    cookieName: "websec.csrf",
    headerName: "x-csrf-token",
    // Safe methods must not change state, so they don't need a token.
    ignoredMethods: ["GET", "HEAD", "OPTIONS"],
    // Nothing skips CSRF unless you list it.
    ignorePaths: [],
    // 32 random bytes: csrf-csrf's own default, far beyond guessing.
    size: 32,
  },

  sanitize: {
    enabled: true,
    // Strip <script>, event handlers and similar from incoming strings.
    html: { enabled: true },
    // Block {"$gt": ""}-style keys that turn into MongoDB operators.
    noSqlKeys: { enabled: true },
    // Block "__proto__" and "constructor.prototype" keys (prototype pollution).
    prototypeKeys: { enabled: true },
    // ?role=user&role=admin becomes one value, not a surprise array.
    hpp: { enabled: true, whitelist: [] },
  },

  validation: {
    // Unknown fields are dropped so they can't reach the database (mass assignment).
    stripUnknown: true,
    // 400 responses say which field was wrong; this reveals only the schema the client already sends.
    exposeIssues: true,
  },

  logging: {
    enabled: true,
    level: "info",
    // pino path syntax. Credentials must never end up in log files.
    // Note: in pino "*" matches ONE level only, so "*.password" covers
    // { user: { password } } but not req.body.password; that needs its own path.
    redact: [
      "req.headers.authorization",
      "req.headers.cookie",
      'req.headers["x-csrf-token"]',
      'req.headers["x-api-key"]',
      'res.headers["set-cookie"]',
      "req.body.password",
      "req.body.token",
      "req.body.secret",
      "*.password",
      "*.token",
      "*.secret",
    ],
    requestIdHeader: "x-request-id",
    // An incoming request id is attacker-controlled; generate our own by default.
    trustRequestIdHeader: false,
    // Every blocked request is logged with a reason code.
    logBlocked: true,
  },

  // Off: trusting X-Forwarded-For without a proxy lets anyone fake their IP
  // and dodge the rate limiter. Turn on only behind a real proxy.
  trustProxy: false,

  env: {
    enabled: true,
    requiredSecrets: ["SESSION_SECRET", "CSRF_SECRET", "JWT_SECRET"],
    // 32 characters: enough entropy for HMAC keys when randomly generated.
    minSecretLength: 32,
  },

  access: {
    // Honest "not found"; switch to 403 to hide which ids exist.
    missingResourceStatus: 404,
  },

  // OWASP Password Storage Cheat Sheet: argon2id, m=19 MiB, t=2, p=1.
  passwords: {
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
    // 1 KiB is far longer than any passphrase but keeps hashing cost bounded.
    maxLength: 1024,
  },

  jwt: {
    // HMAC-SHA256 with JWT_SECRET; the only algorithm accepted when verifying.
    algorithm: "HS256",
    // Short-lived: a stolen token is useful for 15 minutes at most.
    expiresIn: "15m",
    // 5 seconds absorbs small clock drift between servers.
    clockToleranceSec: 5,
  },
});
