/*
 * The files `websec init` writes. The config lists every option with its
 * secure default (a test loads the generated file and checks it resolves
 * to exactly websec-kit's defaults, so this can't silently drift).
 */

export type ConfigFormat = "esm" | "cjs" | "ts";

const HEADER = `// websec-kit settings (created by \`websec init\`).
//
// Every value below is websec-kit's secure default, so this file changes
// nothing until you edit it. Change only what your app needs, and keep the
// comment that says why the default exists in mind when you do.
//
// Secrets are NOT in this file. websec-kit reads SESSION_SECRET, CSRF_SECRET
// and JWT_SECRET from the environment (see .env.example).
`;

const BODY = `{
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
        // No inline event handlers like onclick="...".
        scriptSrcAttr: ["'none'"],
        styleSrc: ["'self'"],
        // data: URLs are common for small images and cannot run script.
        imgSrc: ["'self'", "data:"],
        // Plugins (<object>, <embed>) are an old, risky attack surface.
        objectSrc: ["'none'"],
        // Stops an injected <base> tag from redirecting every relative URL.
        baseUri: ["'self'"],
        // No site may frame us (clickjacking).
        frameAncestors: ["'none'"],
        // Forms may only submit to our own origin.
        formAction: ["'self'"],
        // Upgrade any stray http:// sub-resource to https://.
        upgradeInsecureRequests: [],
      },
    },
    strictTransportSecurity: {
      enabled: true,
      // One year: what browsers and the HSTS preload list expect.
      maxAge: 31_536_000,
      includeSubDomains: true,
      // Preloading is hard to undo, so it stays an explicit opt-in.
      preload: false,
    },
    // Browsers must not guess a file's type.
    xContentTypeOptions: true,
    // Legacy clickjacking protection for old browsers.
    xFrameOptions: { enabled: true, action: "deny" },
    // Never send our URLs (which may contain ids or tokens) to other sites.
    referrerPolicy: { enabled: true, policy: "no-referrer" },
    crossOriginOpenerPolicy: "same-origin",
    crossOriginResourcePolicy: "same-origin",
    // Turns off powerful browser features (camera, microphone, geolocation,
    // payment, usb and more). Allow one for this site: { geolocation: ["self"] }.
    permissionsPolicy: { enabled: true, features: {} },
    // Hides "X-Powered-By: Express".
    xPoweredBy: false,
  },

  cors: {
    enabled: true,
    // No cross-origin requests until you list origins, e.g. ["https://app.example.com"].
    origins: [],
    // Cookies are not sent cross-origin unless you opt in.
    credentials: false,
    methods: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type", "X-CSRF-Token"],
    // Browsers may cache a preflight answer for 10 minutes.
    maxAge: 600,
  },

  rateLimit: {
    enabled: true,
    // 100 requests per 15 minutes per IP. If a shared store fails, keep the site up.
    global: { enabled: true, windowMs: 15 * 60 * 1000, limit: 100, onStoreError: "allow" },
    // Used by security.authLimiter() on login/signup/reset routes.
    authRoutes: {
      enabled: true,
      // 5 attempts per 15 minutes: blocks password guessing.
      windowMs: 15 * 60 * 1000,
      limit: 5,
      // Successful logins still count, so the counter can't be reset by logging in.
      skipSuccessfulRequests: false,
      // If a shared store fails, refuse logins (503) rather than allow unlimited guessing.
      onStoreError: "block",
    },
    standardHeaders: "draft-8",
    legacyHeaders: false,
    // More than one server? Share the counts, e.g. with rate-limit-redis:
    // store: ({ prefix }) => new RedisStore({ sendCommand, prefix }),
  },

  bodyLimit: {
    enabled: true,
    // Plenty for JSON forms; stops memory-exhaustion payloads.
    json: "100kb",
    urlencoded: "100kb",
  },

  cookies: {
    // JavaScript can't read the cookie, so XSS can't steal it.
    httpOnly: true,
    // HTTPS-only in production; relaxed on plain-http localhost in development.
    secure: "auto",
    // Not sent on cross-site POSTs, but normal links keep working.
    sameSite: "lax",
    // "__Host-" cookies can't be overwritten by subdomains.
    hostPrefix: true,
    path: "/",
    // Two hours: limits how long a stolen cookie is useful.
    maxAge: 2 * 60 * 60 * 1000,
    // domain: "example.com", // only if subdomains must share the cookie (turns hostPrefix off)
  },

  csrf: {
    enabled: true,
    cookieName: "websec.csrf",
    headerName: "x-csrf-token",
    // Safe methods must not change state, so they don't need a token.
    ignoredMethods: ["GET", "HEAD", "OPTIONS"],
    ignorePaths: [],
    size: 32,
    // With sessions, bind tokens to the session:
    // getSessionIdentifier: (req) => req.session.id,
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
    // Unknown fields are dropped so they can't reach the database.
    stripUnknown: true,
    exposeIssues: true,
  },

  logging: {
    enabled: true,
    level: "info",
    // Credentials must never end up in log files.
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
    // An incoming request id is attacker-controlled; generate our own.
    trustRequestIdHeader: false,
    logBlocked: true,
    // logger: myPinoLogger, // reuse your own pino logger
  },

  // Turn on ONLY behind a real reverse proxy; otherwise anyone can fake their IP.
  trustProxy: false,

  env: {
    enabled: true,
    requiredSecrets: ["SESSION_SECRET", "CSRF_SECRET", "JWT_SECRET"],
    minSecretLength: 32,
  },

  access: {
    // Switch to 403 to hide which ids exist.
    missingResourceStatus: 404,
  },

  // argon2id with the OWASP minimum: m=19 MiB, t=2, p=1.
  passwords: {
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
    maxLength: 1024,
  },

  jwt: {
    algorithm: "HS256",
    // Short-lived: a stolen token is useful for 15 minutes at most.
    expiresIn: "15m",
    clockToleranceSec: 5,
    // issuer: "https://api.example.com",
    // audience: "my-app",
  },
}`;

export function securityConfigSource(format: ConfigFormat): string {
  switch (format) {
    case "ts":
      return `${HEADER}
import type { WebsecUserConfig } from "websec-kit";

const securityConfig = ${BODY} satisfies WebsecUserConfig;

export default securityConfig;
`;
    case "esm":
      return `${HEADER}
/** @type {Parameters<typeof import("websec-kit").websec>[0]} */
const securityConfig = ${BODY};

export default securityConfig;
`;
    case "cjs":
      return `${HEADER}
/** @type {Parameters<typeof import("websec-kit").websec>[0]} */
const securityConfig = ${BODY};

module.exports = securityConfig;
`;
  }
}

export const ENV_EXAMPLE = `# Copy to .env (never commit .env) and fill in real values.
# Each secret must be at least 32 random characters. Generate one with:
#   node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
SESSION_SECRET=
CSRF_SECRET=
JWT_SECRET=

# Anything other than "development" or "test" means production rules.
NODE_ENV=production
`;

export const GITIGNORE_ENTRY = "\n# Local secrets (added by websec init)\n.env\n";

export type ModuleStyle = "esm" | "cjs";

/** The lines that wire websec into an app. */
/**
 * The lines that wire websec into the app. `configIsEsm`: the generated
 * config uses `export default` (ES-module or TS projects), so a CommonJS
 * entry file must take `.default` from require().
 */
export function snippetLines(
  style: ModuleStyle,
  configImport: string,
  appName = "app",
  configIsEsm = false,
) {
  return {
    imports:
      style === "esm"
        ? [`import { websec } from "websec-kit";`, `import securityConfig from "${configImport}";`]
        : [
            `const { websec } = require("websec-kit");`,
            `const securityConfig = require("${configImport}")${configIsEsm ? ".default" : ""};`,
          ],
    use: `${appName}.use(websec(securityConfig));`,
  };
}
