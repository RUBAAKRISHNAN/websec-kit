# websec-kit

[![npm](https://img.shields.io/npm/v/websec-kit)](https://www.npmjs.com/package/websec-kit)
[![CI](https://github.com/RUBAAKRISHNAN/websec-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/RUBAAKRISHNAN/websec-kit/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/RUBAAKRISHNAN/websec-kit/badge)](https://scorecard.dev/viewer/?uri=github.com/RUBAAKRISHNAN/websec-kit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Strong-default security middleware for Express: one call adds the common web
protections, in the right order, built only from well-known packages.

> **Status:** early development (0.x): the API may change before 1.0.

## Installation

Requires Node.js `^22.22.2 || >=24.15.0` and Express `^4.21.0` or 5.

```sh
npm install websec-kit express
```

Optional extras:

```sh
npm install @websec-kit/frontend          # browser helpers: sanitizeHtml, secureFetch, safe links
npm install --save-dev @websec-kit/cli    # the websec command: websec init, websec audit
```

| Package                                                                      | What it is                                               |
| ---------------------------------------------------------------------------- | -------------------------------------------------------- |
| [`websec-kit`](https://www.npmjs.com/package/websec-kit)                     | The Express middleware (start here)                      |
| [`@websec-kit/frontend`](https://www.npmjs.com/package/@websec-kit/frontend) | Browser helpers (optional)                               |
| [`@websec-kit/cli`](https://www.npmjs.com/package/@websec-kit/cli)           | `websec init` and `websec audit` (optional)              |
| [`@websec-kit/core`](https://www.npmjs.com/package/@websec-kit/core)         | Shared config; installed automatically with `websec-kit` |

In production (`NODE_ENV` unset or `production`), set `SESSION_SECRET`,
`CSRF_SECRET` and `JWT_SECRET` to at least 32 random characters each, or
`websec()` refuses to start. One way to make one:

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

To set up an existing project in one step, install the CLI and run
`websec init` (it shows every command before running it):

```sh
npm install --save-dev @websec-kit/cli
npm exec websec init
```

websec-kit does not invent cryptography or security logic. It combines
well-known packages (`helmet`, `cors`, `express-rate-limit`, `csrf-csrf`,
`argon2`, `jose`, `zod`, `pino` and others) in a fixed order, with safe
defaults. Some protections are automatic as soon as you call `websec()`;
others are helpers your routes must use. It does not make an application
secure on its own (see
[what it does not protect against](#what-it-does-not-protect-against)).

## Quick start

Requires Node.js `^22.22.2 || >=24.15.0` and Express `^4.21.0` or 5
(Express is a peer dependency: older 4.x versions must be upgraded first).

```js
const express = require("express");
const { websec } = require("websec-kit"); // 1

const app = express();
app.use(websec()); // 2: headers, CORS, rate limit, body limits, input checks, CSRF
app.get("/", (req, res) => res.json({ hello: "world" }));
app.listen(3000); // 3
```

Run it with `NODE_ENV=development` on your machine. websec-kit fails closed:
with any other `NODE_ENV` (including unset), `websec()` throws at startup
unless `SESSION_SECRET`, `CSRF_SECRET` and `JWT_SECRET` are each set to at
least 32 random characters. websec-kit reads `process.env` only; it does not
load `.env` files (use `node --env-file=.env app.js` or dotenv). `websec init`
creates a `.env.example` and the command to generate the secrets. In
PowerShell: `$env:NODE_ENV="development"; node app.js`. (This code block is
run by `tests/docs.test.ts`, both ways: it starts in development and refuses
to start without secrets.)

This minimal form has **no error handler**: an error in a route falls back to
Express's own handler, which shows stack traces in development. For a real
app, let `websec.protect()` mount everything, including the JSON 404 and the
error handler, which must come after your routes:

```js
const app = express();
websec.protect(app, (app, security) => {
  app.get("/csrf-token", security.csrfRoute()); // browsers fetch a CSRF token here
  app.post("/login", security.authLimiter(), login); // 5 attempts per 15 minutes
  app.get("/notes/:id", security.requireAuth(verify), security.requireOwner(ownerOf), show);
});
```

Or, in an existing project, `websec init` (the `websec` CLI; run it from an
npm script or as `node node_modules/@websec-kit/cli/dist/index.js init`) installs
the package, writes a commented `security.config.js` (`.ts` in TypeScript
projects) and shows where the
lines go; `websec audit` scores a project and, optionally, a server you own.
Package details: [websec-kit](./packages/express/README.md),
[@websec-kit/frontend](./packages/frontend/README.md),
[websec CLI](./packages/cli/README.md).

## What it protects against

"Automatic" means `app.use(websec())` is enough; "you add" means a route or
the app must use a helper. The test column links the proof: an attack test
that exploits the deliberately vulnerable demo app and fails against the same
app protected by websec-kit, or, where noted, unit tests.

| Attack                                       | Protection                                                                                                  | Automatic?                                           | Test                                                                                             |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Cross-site request forgery                   | `csrf-csrf` double-submit tokens on every unsafe method, `SameSite=Lax` cookies                             | yes                                                  | [csrf](./tests/attacks/csrf.test.ts)                                                             |
| Reflected and stored XSS                     | Strict CSP (no inline script), input HTML sanitized with DOMPurify; your templates must still encode output | yes                                                  | [reflected](./tests/attacks/xss-reflected.test.ts), [stored](./tests/attacks/xss-stored.test.ts) |
| NoSQL operator injection (`{"$gt": ""}`)     | Keys starting with `$` or containing `.` are refused (400)                                                  | yes, for bodies websec parses                        | [nosql-injection](./tests/attacks/nosql-injection.test.ts)                                       |
| Prototype pollution (`{"__proto__": {...}}`) | `__proto__` anywhere and `constructor.prototype` paths are refused (400 `PROTOTYPE_KEY_BLOCKED`)            | yes, for bodies, query and `guardParams()`           | [prototype-pollution](./tests/attacks/prototype-pollution.test.ts)                               |
| Password guessing                            | 5 attempts per 15 minutes on routes using `authLimiter()`                                                   | you add                                              | [brute-force](./tests/attacks/brute-force.test.ts)                                               |
| Request floods from one IP                   | 100 requests per 15 minutes per IP                                                                          | yes                                                  | unit tests ([rateLimit](./packages/express/test/rateLimit.test.ts))                              |
| Cross-origin reads with cookies              | CORS sends no allow headers until you list an origin (the browser enforces it); never `*` with credentials  | yes                                                  | [cors](./tests/attacks/cors.test.ts)                                                             |
| Memory-exhaustion bodies                     | JSON and form bodies over 100 kB get 413                                                                    | yes                                                  | [oversized-body](./tests/attacks/oversized-body.test.ts)                                         |
| Version leaks, missing headers on errors     | No `X-Powered-By`; security headers on every response, including errors and 404s                            | yes                                                  | [info-leak](./tests/attacks/info-leak.test.ts)                                                   |
| Stack traces in error pages                  | Generic JSON errors                                                                                         | you add `errorHandler()` (or use `websec.protect()`) | [info-leak](./tests/attacks/info-leak.test.ts)                                                   |
| Reading another user's data (IDOR)           | `requireOwner()`                                                                                            | you add                                              | [idor](./tests/attacks/idor.test.ts)                                                             |
| Weak password storage                        | `hashPassword()`: argon2id with OWASP's parameters                                                          | you add                                              | [weak-storage](./tests/attacks/weak-storage.test.ts)                                             |
| Clickjacking, MIME sniffing, referrer leaks  | `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`                                 | yes                                                  | unit tests ([headers](./packages/express/test/headers.test.ts))                                  |
| Abuse of powerful browser features           | `Permissions-Policy` turns off camera, microphone, geolocation, payment, USB and others                     | yes                                                  | unit tests ([permissionsPolicy](./packages/express/test/permissionsPolicy.test.ts))              |
| Faked client IPs dodging the rate limit      | `X-Forwarded-For` ignored unless you set `trustProxy`                                                       | yes                                                  | [brute-force](./tests/attacks/brute-force.test.ts)                                               |

The SQL injection test ([sql-injection](./tests/attacks/sql-injection.test.ts))
also passes against the protected app, but **because that app uses
parameterized queries**, not because of websec-kit.

## What it does NOT protect against

Be clear about these before relying on it:

- **Broken access-control logic.** `requireAuth()` and `requireOwner()` only
  run where you put them. A route without them is open
  ([limits test](./tests/attacks/limits.test.ts)). There are no roles:
  admin-only routes and other permission rules are the app's job.
- **Business-logic flaws:** negative quantities, skipping a payment step,
  reusing a coupon. No middleware knows your rules.
- **SQL built by string concatenation.** Input can pass every check and
  still break a concatenated query
  ([limits test](./tests/attacks/limits.test.ts)). Use parameterized
  queries. `websec audit` only flags likely spots.
- **Leaked secrets.** If `JWT_SECRET` or a database password leaks, attackers
  can forge tokens. websec-kit checks secrets are present and long, not that
  they are secret.
- **Hosting and server hardening:** TLS configuration, firewalls, OS patches,
  container and cloud permissions, database exposure.
- **Phishing and social engineering**, and stolen credentials used
  correctly.
- **Compromised dependencies** (yours or ours) beyond what `npm audit`
  reports.
- **Denial of service** beyond simple per-IP rate limits and body size
  limits (no protection against distributed floods or slow requests).
- **Output encoding.** Input sanitizing is a second line of defence; your
  templates must still encode output for HTML, attributes, URLs and scripts.
  The sanitizer removes tags and event handlers from markup. Text such as
  `" onfocus="alert(1)` has no tag and passes unchanged; it is only
  dangerous where a template writes it unescaped into an attribute, and only
  output escaping fixes that (CSP blocks the handler as a backstop).
  `<form>` and `<input>` pass too.
- **Prototype pollution in your own code.** websec-kit refuses
  `__proto__` and `constructor.prototype` keys in what it parses, but other
  paths (a header, a route's own parser without `guardBody()`, data from a
  database) are not checked. Never deep-merge untrusted data into your own
  objects.
- **One header is not set:** `Cross-Origin-Embedder-Policy` (see
  [docs/threat-model.md](./docs/threat-model.md)).

## Middleware order

`websec()` returns an array of middleware that always runs in this order;
the reasons are in [docs/architecture.md](./docs/architecture.md).

```mermaid
flowchart TD
  A["1. Request context: request id, logger, trust proxy"] --> B["2. Security headers (helmet)"]
  B --> C["3. CORS"]
  C --> D["4. Global rate limit"]
  D --> E["5. Body parsers (size limits)"]
  E --> F["6. Cookie parser"]
  F --> G["7. Prototype keys, Parameter pollution (hpp), NoSQL key blocker, HTML sanitizer"]
  G --> H["8. CSRF check"]
  H --> I["9. Your routes"]
  I --> J["10. notFound() then errorHandler()"]
```

In words: requests are identified and logged first, so every later step can
log with the request id; headers go on before anything can fail, so even
errors carry them; CORS answers and floods are handled before any body is
parsed (CORS only decides the response headers: the browser enforces them,
and CSRF stops forged unsafe requests); input is cleaned before CSRF and your
routes see it; the error
handler goes last, because Express only sends errors to handlers added after
the route.

## Results: the demo apps before and after

**In a real app:** [websec-kit on OWASP NodeGoat](./docs/results-nodegoat.md):
what it stops, stops partly and does not stop, and what the app had to change.

From [docs/results.md](./docs/results.md), generated by running the real
`websec audit` against both demo apps (`npm run demo:results`):

|                   | vulnerable-app (before) | protected-app (after) |
| ----------------- | ----------------------- | --------------------- |
| **Score**         | **24/100**              | **93/100**            |
| critical findings | 1                       | 0                     |
| high findings     | 3                       | 0                     |
| medium findings   | 4                       | 1                     |
| low findings      | 3                       | 1                     |
| checks skipped    | 3                       | 3                     |

The score measures what `websec audit` can see from outside and in the
code; it is not a security rating.

## OWASP Top 10 (2021) coverage

"Full" would mean the category is handled without any work from you; no row
qualifies. "Partial" means websec-kit covers part of it by default or gives
you a helper you must use.

| Category                                       | Coverage    | What covers it                                                                                                                                                     |
| ---------------------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A01 Broken Access Control                      | Partial     | CSRF tokens, strict CORS by default; `requireAuth()` / `requireOwner()` and `access.missingResourceStatus`, only where you use them                                |
| A02 Cryptographic Failures                     | Partial     | HSTS, Secure/HttpOnly/`__Host-` cookies, argon2id passwords, one JWT algorithm, required secret length                                                             |
| A03 Injection                                  | Partial     | NoSQL operator keys refused, HTML sanitizing, CSP against XSS, `validate()`; **not** SQL built from strings                                                        |
| A04 Insecure Design                            | Not covered | Design is yours; the [threat model](./docs/threat-model.md) shows how this project approached it                                                                   |
| A05 Security Misconfiguration                  | Partial     | Secure defaults, config validated at startup (unknown keys refused), fail-closed `NODE_ENV`, security headers, no stack traces                                     |
| A06 Vulnerable and Outdated Components         | Partial     | Only if you run `websec audit` (it runs `npm audit` when there is a lockfile); you still have to update                                                            |
| A07 Identification and Authentication Failures | Partial     | Auth rate limit, `hashPassword()` / `verifyPassword()`, short-lived JWTs; no session management, MFA or account lockout                                            |
| A08 Software and Data Integrity Failures       | Partial     | `__proto__` and `constructor.prototype` keys in requests are refused (prototype pollution); this repository's own releases use npm provenance and signature checks |
| A09 Security Logging and Monitoring Failures   | Partial     | pino logs with request ids, redacted credentials and a reason code for most blocked requests (the rest are logged by status); no alerting or log storage           |
| A10 Server-Side Request Forgery                | Not covered | Validate outgoing URLs yourself                                                                                                                                    |

## Configuration reference

Pass any subset to `websec(config)`; everything left out keeps its secure
default. The config is checked at startup: an unknown key (for example a
typo) or an unsafe value throws a clear error. Turning a protection off
needs an explicit `enabled: false`. (`cookies.enabled`, `access.enabled` and
`validation.enabled` were removed in 0.1.0 because they never switched
anything off; passing one is now an error.) The defaults and the reason for each are
in [`packages/core/src/defaults.ts`](./packages/core/src/defaults.ts).

**Strict mode.** Production rules apply unless `NODE_ENV` is exactly
`development` or `test` (case and spaces ignored); unset or unknown values
such as `staging` count as production. In production every name in
`env.requiredSecrets` must be set in the environment and at least
`env.minSecretLength` characters long.

### `headers` (helmet)

| Option                                                             | Default               | Meaning                                                                                                                        |
| ------------------------------------------------------------------ | --------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `headers.enabled`                                                  | `true`                | Send the security headers below.                                                                                               |
| `headers.contentSecurityPolicy.enabled`                            | `true`                | Send a Content-Security-Policy.                                                                                                |
| `headers.contentSecurityPolicy.reportOnly`                         | `false`               | Only report violations instead of blocking.                                                                                    |
| `headers.contentSecurityPolicy.directives`                         | see below             | Any CSP directive in camelCase; `null` removes one (except `defaultSrc`).                                                      |
| `headers.contentSecurityPolicy.directives.defaultSrc`              | `["'self'"]`          | Fallback for most other directives. Cannot be removed.                                                                         |
| `headers.contentSecurityPolicy.directives.scriptSrc`               | `["'self'"]`          | No inline or third-party scripts (use `cspNonce()` for one inline script).                                                     |
| `headers.contentSecurityPolicy.directives.scriptSrcAttr`           | `["'none'"]`          | No inline event handlers such as `onclick`.                                                                                    |
| `headers.contentSecurityPolicy.directives.styleSrc`                | `["'self'"]`          | No inline styles.                                                                                                              |
| `headers.contentSecurityPolicy.directives.imgSrc`                  | `["'self'", "data:"]` | Images from this site and `data:` URLs.                                                                                        |
| `headers.contentSecurityPolicy.directives.objectSrc`               | `["'none'"]`          | No plugins.                                                                                                                    |
| `headers.contentSecurityPolicy.directives.baseUri`                 | `["'self'"]`          | An injected `<base>` can't redirect relative URLs.                                                                             |
| `headers.contentSecurityPolicy.directives.frameAncestors`          | `["'none'"]`          | No site may frame this one (clickjacking).                                                                                     |
| `headers.contentSecurityPolicy.directives.formAction`              | `["'self'"]`          | Forms submit only to this site.                                                                                                |
| `headers.contentSecurityPolicy.directives.upgradeInsecureRequests` | `[]` (on)             | Load `http://` sub-resources over HTTPS.                                                                                       |
| `headers.strictTransportSecurity.enabled`                          | `true`                | Send HSTS.                                                                                                                     |
| `headers.strictTransportSecurity.maxAge`                           | `31536000`            | One year, in seconds.                                                                                                          |
| `headers.strictTransportSecurity.includeSubDomains`                | `true`                | Covers subdomains too.                                                                                                         |
| `headers.strictTransportSecurity.preload`                          | `false`               | Opt in to the preload list (hard to undo).                                                                                     |
| `headers.xContentTypeOptions`                                      | `true`                | `nosniff`.                                                                                                                     |
| `headers.xFrameOptions.enabled`                                    | `true`                | Legacy clickjacking header.                                                                                                    |
| `headers.xFrameOptions.action`                                     | `"deny"`              | `"deny"` or `"sameorigin"`.                                                                                                    |
| `headers.referrerPolicy.enabled`                                   | `true`                | Send Referrer-Policy.                                                                                                          |
| `headers.referrerPolicy.policy`                                    | `"no-referrer"`       | Any standard Referrer-Policy value.                                                                                            |
| `headers.crossOriginOpenerPolicy`                                  | `"same-origin"`       | Isolates the window from pages it opens.                                                                                       |
| `headers.crossOriginResourcePolicy`                                | `"same-origin"`       | `"same-origin"`, `"same-site"` or `"cross-origin"`.                                                                            |
| `headers.xPoweredBy`                                               | `false`               | `false` removes `X-Powered-By: Express`.                                                                                       |
| `headers.permissionsPolicy.enabled`                                | `true`                | Send `Permissions-Policy`.                                                                                                     |
| `headers.permissionsPolicy.features`                               | see below             | Feature name to allowlist: `[]` off, `["self"]` this origin, `["*"]` all, `"https://..."` an origin; `null` drops the feature. |
| `headers.permissionsPolicy.features.accelerometer`                 | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.ambient-light-sensor`          | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.bluetooth`                     | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.camera`                        | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.display-capture`               | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.geolocation`                   | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.gyroscope`                     | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.hid`                           | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.idle-detection`                | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.magnetometer`                  | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.microphone`                    | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.midi`                          | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.payment`                       | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.screen-wake-lock`              | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.serial`                        | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.usb`                           | `[]`                  | Off for this page and its frames.                                                                                              |
| `headers.permissionsPolicy.features.xr-spatial-tracking`           | `[]`                  | Off for this page and its frames.                                                                                              |

### `cors`

| Option                | Default                          | Meaning                                                                                            |
| --------------------- | -------------------------------- | -------------------------------------------------------------------------------------------------- |
| `cors.enabled`        | `true`                           | Apply the CORS policy (off = the `cors` step is not mounted).                                      |
| `cors.origins`        | `[]`                             | Exact origins allowed, e.g. `"https://app.example.com"`. `"*"` only alone and without credentials. |
| `cors.credentials`    | `false`                          | Allow cookies on cross-origin requests from the listed origins.                                    |
| `cors.methods`        | `GET HEAD POST PUT PATCH DELETE` | Allowed methods.                                                                                   |
| `cors.allowedHeaders` | `Content-Type, X-CSRF-Token`     | Allowed request headers.                                                                           |
| `cors.maxAge`         | `600`                            | Seconds a browser may cache a preflight answer.                                                    |

### `rateLimit` (express-rate-limit)

| Option                                        | Default       | Meaning                                                                                                                                                                                          |
| --------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `rateLimit.enabled`                           | `true`        | Master switch for both limiters.                                                                                                                                                                 |
| `rateLimit.global.enabled`                    | `true`        | Limit every request per client IP.                                                                                                                                                               |
| `rateLimit.global.windowMs`                   | `900000`      | 15 minutes.                                                                                                                                                                                      |
| `rateLimit.global.limit`                      | `100`         | Requests per window.                                                                                                                                                                             |
| `rateLimit.global.onStoreError`               | `"allow"`     | If a shared store fails: let requests through (logged).                                                                                                                                          |
| `rateLimit.global.skip`                       | none          | Function `(req) => boolean`: requests it returns exactly `true` for are not counted (e.g. static assets). Everything else stays limited. See [static files](#static-files-and-the-global-limit). |
| `rateLimit.authRoutes.enabled`                | `true`        | Enable `authLimiter()`.                                                                                                                                                                          |
| `rateLimit.authRoutes.windowMs`               | `900000`      | 15 minutes.                                                                                                                                                                                      |
| `rateLimit.authRoutes.limit`                  | `5`           | Attempts per window, shared by every route using `authLimiter()`.                                                                                                                                |
| `rateLimit.authRoutes.skipSuccessfulRequests` | `false`       | Successful logins still count. Set `true` only if your FAILED logins answer 4xx: a failed login answered with 200 (a re-rendered form) would never be counted.                                   |
| `rateLimit.authRoutes.onStoreError`           | `"block"`     | If a shared store fails: refuse with 503.                                                                                                                                                        |
| `rateLimit.standardHeaders`                   | `"draft-8"`   | The `RateLimit` header format (`true`, `false` or a draft).                                                                                                                                      |
| `rateLimit.legacyHeaders`                     | `false`       | Old `X-RateLimit-*` headers.                                                                                                                                                                     |
| `rateLimit.store`                             | none (memory) | A **function** returning a new store (e.g. Redis), called once per limiter, so several servers share counts.                                                                                     |

### `bodyLimit`

| Option                 | Default   | Meaning                                      |
| ---------------------- | --------- | -------------------------------------------- |
| `bodyLimit.enabled`    | `true`    | Parse JSON and form bodies with size limits. |
| `bodyLimit.json`       | `"100kb"` | Largest JSON body (larger gets 413).         |
| `bodyLimit.urlencoded` | `"100kb"` | Largest form body.                           |

### `cookies` (used by `secureCookie()`; the CSRF cookies use only `sameSite`, `secure` and the prefix)

| Option               | Default   | Meaning                                                     |
| -------------------- | --------- | ----------------------------------------------------------- |
| `cookies.httpOnly`   | `true`    | JavaScript can't read the cookie.                           |
| `cookies.secure`     | `"auto"`  | `"auto"`: HTTPS-only in production, not in development.     |
| `cookies.sameSite`   | `"lax"`   | `"lax"`, `"strict"` or `"none"` (`"none"` requires secure). |
| `cookies.hostPrefix` | `true`    | Use the `__Host-` name prefix when the rules allow it.      |
| `cookies.path`       | `"/"`     | Cookie path.                                                |
| `cookies.domain`     | none      | Cookie domain (disables `__Host-`).                         |
| `cookies.maxAge`     | `7200000` | Two hours, in milliseconds.                                 |

### `csrf` (csrf-csrf)

| Option                      | Default            | Meaning                                                                                                                                       |
| --------------------------- | ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `csrf.enabled`              | `true`             | Check a token on unsafe methods.                                                                                                              |
| `csrf.cookieName`           | `"websec.csrf"`    | Token cookie (gets `__Host-` when allowed).                                                                                                   |
| `csrf.headerName`           | `"x-csrf-token"`   | Header the token must come in.                                                                                                                |
| `csrf.ignoredMethods`       | `GET HEAD OPTIONS` | Only these safe methods may be listed.                                                                                                        |
| `csrf.ignorePaths`          | `[]`               | Exact paths or `"/prefix/*"` for token-authenticated routes (never `/` or `/*`).                                                              |
| `csrf.size`                 | `32`               | Token size in bytes (16 to 128).                                                                                                              |
| `csrf.bodyField`            | none (off)         | Also read the token from this field of a form-encoded body, for plain HTML forms (the header wins). See [forms](#server-rendered-html-forms). |
| `csrf.getSessionIdentifier` | none               | `(req) => sessionId` to bind tokens to your login session.                                                                                    |

### `sanitize`

| Option                           | Default | Meaning                                                                            |
| -------------------------------- | ------- | ---------------------------------------------------------------------------------- |
| `sanitize.enabled`               | `true`  | Master switch for the three input steps.                                           |
| `sanitize.html.enabled`          | `true`  | Clean HTML in incoming strings (DOMPurify).                                        |
| `sanitize.prototypeKeys.enabled` | `true`  | Refuse `__proto__` and `constructor.prototype` keys (400 `PROTOTYPE_KEY_BLOCKED`). |
| `sanitize.noSqlKeys.enabled`     | `true`  | Refuse keys like `$gt` or `a.b`.                                                   |
| `sanitize.hpp.enabled`           | `true`  | Repeated query parameters become one value.                                        |
| `sanitize.hpp.whitelist`         | `[]`    | Parameters allowed to be arrays.                                                   |

### `validation` (used by `validate()`)

| Option                    | Default | Meaning                                             |
| ------------------------- | ------- | --------------------------------------------------- |
| `validation.stripUnknown` | `true`  | `false` makes websec reject unknown top-level keys. |
| `validation.exposeIssues` | `true`  | 400 responses say which field was wrong.            |

### `logging` (pino)

| Option                         | Default                                             | Meaning                                                                                                                            |
| ------------------------------ | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `logging.enabled`              | `true`                                              | Log requests and blocked requests.                                                                                                 |
| `logging.level`                | `"info"`                                            | pino level, or `"silent"`.                                                                                                         |
| `logging.redact`               | passwords, tokens, secrets, auth and cookie headers | pino paths never written to logs.                                                                                                  |
| `logging.requestIdHeader`      | `"x-request-id"`                                    | Response header carrying the request id (and the incoming one, if trusted).                                                        |
| `logging.trustRequestIdHeader` | `false`                                             | Reuse an incoming request id (attacker-controlled).                                                                                |
| `logging.logBlocked`           | `true`                                              | Log blocked requests with a reason code (body-size, store-failure and not-found responses are logged by pino-http by status only). |
| `logging.logger`               | none                                                | An existing pino logger to reuse.                                                                                                  |

### Other sections

| Option                         | Default                                 | Meaning                                                                                              |
| ------------------------------ | --------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `trustProxy`                   | `false`                                 | Express "trust proxy": `false`, a hop count, or a list of IPs/subnets. `true` trusts anyone (avoid). |
| `env.enabled`                  | `true`                                  | Check secrets at startup.                                                                            |
| `env.requiredSecrets`          | `SESSION_SECRET CSRF_SECRET JWT_SECRET` | Environment variables that must be set in production.                                                |
| `env.minSecretLength`          | `32`                                    | Shortest accepted secret.                                                                            |
| `access.missingResourceStatus` | `404`                                   | `403` hides which ids exist.                                                                         |
| `passwords.memoryCost`         | `19456`                                 | argon2id memory in KiB (OWASP minimum, enforced).                                                    |
| `passwords.timeCost`           | `2`                                     | Iterations (minimum 2).                                                                              |
| `passwords.parallelism`        | `1`                                     | Threads.                                                                                             |
| `passwords.maxLength`          | `1024`                                  | Longest password in bytes (bounds hashing cost).                                                     |
| `jwt.algorithm`                | `"HS256"`                               | `HS256`, `HS384` or `HS512`; the only one accepted.                                                  |
| `jwt.expiresIn`                | `"15m"`                                 | Token lifetime.                                                                                      |
| `jwt.issuer`                   | none                                    | `iss` to set and require.                                                                            |
| `jwt.audience`                 | none                                    | `aud` to set and require.                                                                            |
| `jwt.clockToleranceSec`        | `5`                                     | Allowed clock difference.                                                                            |

## API at a glance

From `websec-kit`: `websec` (also the default export), `hashPassword`,
`verifyPassword`, `needsRehash`, `PasswordError`, `signToken`, `verifyToken`,
`TokenError`. The helpers on the object `websec()` returns are also on
`websec` itself (they use the latest `websec()` call): `websec.authLimiter`,
`websec.validate`, `websec.requireAuth`, `websec.requireOwner`,
`websec.guardParams`, `websec.guardBody`, `websec.secureCookie`,
`websec.cspNonce`, `websec.csrfToken`, `websec.csrfRoute`,
`websec.notFound`, `websec.errorHandler` and `websec.protect`. Each is
described in the [websec-kit README](./packages/express/README.md#helpers).

From `@websec-kit/frontend` (browser, and Node with jsdom): `sanitizeHtml`,
`sanitizeToTrustedHTML`, `safeUrl`, `safeLinkProps`, `isSameOrigin`,
`BLANK_URL`, `DEFAULT_LINK_PROTOCOLS`, `secureFetch`, `createSecureFetch`,
`SecureFetchError`, `safeStorage`, `createSafeStorage`, `SafeStorageError`,
`getCspNonce`, `createTrustedTypesPolicy`; see its
[README](./packages/frontend/README.md).

## Recipes

### React (or any SPA) with an Express API

- Same origin (the API serves the app, or a dev proxy): nothing to
  configure for CORS.
- API on another origin: `websec({ cors: { origins: ["https://app.example.com"], credentials: true } })`.
- Mount `security.csrfRoute()` (e.g. at `/csrf-token`) and call the API with
  `createSecureFetch` from `@websec-kit/frontend`. Same origin:
  `createSecureFetch({ csrfEndpoint: "/csrf-token" })`. API on another
  origin: `createSecureFetch({ csrfEndpoint: "https://api.example.com/csrf-token", allowedOrigins: ["https://api.example.com"] })`.
  It fetches the token, sends it as `x-csrf-token` on unsafe methods (only to
  the token's own origin), and refuses requests to any origin not listed.
- The CSRF and session cookies are `SameSite=Lax`, so a cross-origin API
  works when the app and API are on the same site (for example
  `app.example.com` and `api.example.com`). On different sites the browser
  won't send them; that needs `cookies.sameSite: "none"` (secure cookies
  only), which weakens the CSRF layering, so prefer one site.
- React already escapes `{text}`; use `sanitizeHtml()` only with
  `dangerouslySetInnerHTML`.
- The default CSP allows scripts only from your origin: build tools that
  inject inline scripts need a nonce (`security.cspNonce()`) or a build that
  emits files.

### Allow a browser feature (Permissions-Policy)

The default `Permissions-Policy` turns off powerful features most sites
never use. To let your own pages use one again, set it in one line; the
other features stay off:

```js
app.use(websec({ headers: { permissionsPolicy: { features: { geolocation: ["self"] } } } }));
```

Use `["self", "https://maps.example.com"]` to allow a framed origin too,
`null` to leave the feature out of the header, or
`permissionsPolicy: { enabled: false }` to send no header at all.
Features not in the default list (`fullscreen`, `autoplay`,
`picture-in-picture`, `web-share`, passkeys) keep the browser's defaults.

### Next.js with a custom server

Not tested by this project. In a Next.js custom Express server, mount
websec before Next's handler. Expect to adjust: Next.js pages use inline
scripts, so the default CSP blocks them unless you add nonces; Next.js API
routes that take POSTs need the CSRF header (or `csrf.ignorePaths` plus
another defence). For apps without a custom server, Next.js middleware and
its own header config are the usual place for these protections instead.

### Cookies or JWTs?

- **Browser apps: prefer an HttpOnly session cookie** (`secureCookie()`).
  JavaScript can't read it, so an XSS bug can't steal it; CSRF is handled
  by the CSRF tokens and `SameSite`.
- **JWTs** (`signToken` / `verifyToken`) suit service-to-service calls and
  non-browser clients. Keep them short-lived (default 15 minutes), send them
  in the `Authorization` header, and never store them in `localStorage`
  (`safeStorage` refuses token-like keys).
- A JWT can't be revoked before it expires; a server-side session can.

### Server-rendered HTML forms

A plain `<form method="post">` cannot send the `x-csrf-token` header, so by
default every such form gets 403 `CSRF_INVALID`. Opt in to reading the token
from a form field:

```js
const security = websec({ csrf: { bodyField: "_csrf" } });
app.use(security);
app.use((req, res, next) => {
  res.locals.csrfToken = security.csrfToken(req, res); // for your templates
  next();
});
// in the template: <input type="hidden" name="_csrf" value="{{csrfToken}}">
```

The header still wins when both are sent. Only form-encoded bodies are read
(not JSON, not multipart: upload forms need the header or a small script),
a repeated field counts by its last value (the default parameter-pollution
guard keeps one; that value must still be a valid token), and the field is
removed from form bodies after the check. Trade-off: a custom header also forces a CORS preflight; a form
field does not, so these requests rely on the double-submit cookie and
`SameSite`. If you use sessions, also set `csrf.getSessionIdentifier` and
mount your session middleware before `websec()`.

### Static files and the global limit

The global limit (100 requests per 15 minutes per IP) counts every request
that passes through `websec()`, static files included. A page that loads
ten assets uses up the limit after about ten page views. Two ways out:

```js
// 1. Skip only the asset paths (they keep every other protection and header):
websec({ rateLimit: { global: { skip: (req) => req.url.startsWith("/assets/") } } });

// 2. Or serve static files before websec(): they then get none of its
//    headers, so set the ones that matter for assets yourself.
app.disable("x-powered-by"); // websec() removes it only on responses it handles
app.use(
  "/assets",
  express.static("public", {
    setHeaders: (res) => res.setHeader("X-Content-Type-Options", "nosniff"),
  }),
);
app.use(websec());
```

Either way, every dynamic route stays limited, except under what you skip:
every request matching `skip`, including 404s and any route you mount under
that prefix, is unlimited, so keep the prefix to static files only. `skip` must return exactly
`true`; if it throws, the request is counted. The auth limiter has no skip.

### Logins with express-session

`requireAuth()` needs a function that returns the user, so tell it where your
session keeps the user id:

```js
const auth = security.requireAuth((req) =>
  req.session?.userId ? { id: String(req.session.userId) } : null,
);
app.get(
  "/notes/:userId",
  auth,
  security.requireOwner((req) => req.params.userId),
  show,
);
```

`authLimiter()` counts successful logins too (`skipSuccessfulRequests:
false`). Set it to `true` only if a FAILED login answers 4xx: a login page
that re-renders the form with 200 on a wrong password would never be
counted.

### Inline scripts and styles under the CSP

`security.cspNonce()` gives one response a nonce for `<script nonce>` and
`<style nonce>` blocks. A nonce does not cover inline `style="..."`
attributes or `onclick="..."` handlers: move those into CSS classes and
script files. The CSP has no `'unsafe-inline'`.

### Behind a proxy or load balancer

Set `trustProxy` to the number of proxies in front of the app (often `1`),
or their addresses: `websec({ trustProxy: 1 })`. Otherwise every client
looks like the proxy's IP and shares one rate-limit count. Never use `true`
unless the app is unreachable except through the proxy: anyone could then
fake their IP with `X-Forwarded-For`. With several app instances, also set
`rateLimit.store` so they share counts.

### Deploying with HTTPS

- Terminate TLS at the proxy or platform and redirect HTTP to HTTPS there.
- Set `NODE_ENV=production` and the three secrets from a secret manager,
  never from the repository.
- HSTS (one year, subdomains) and secure cookies are on by default; only
  turn on `headers.strictTransportSecurity.preload` once every subdomain
  serves HTTPS.
- Run `websec audit --url https://your-site` against your own deployment.

## Credits

websec-kit is a thin layer over these packages (runtime dependencies, with
their licenses):

| Package                                                                        | Used for                        | License               |
| ------------------------------------------------------------------------------ | ------------------------------- | --------------------- |
| [helmet](https://helmetjs.github.io/)                                          | Security headers                | MIT                   |
| [cors](https://github.com/expressjs/cors)                                      | CORS policy                     | MIT                   |
| [express-rate-limit](https://github.com/express-rate-limit/express-rate-limit) | Rate limiting                   | MIT                   |
| [csrf-csrf](https://github.com/Psifi-Solutions/csrf-csrf)                      | CSRF tokens                     | ISC                   |
| [cookie-parser](https://github.com/expressjs/cookie-parser)                    | Cookies                         | MIT                   |
| [hpp](https://github.com/analog-nico/hpp)                                      | HTTP parameter pollution        | ISC                   |
| [DOMPurify](https://github.com/cure53/DOMPurify)                               | HTML sanitizing                 | MPL-2.0 or Apache-2.0 |
| [jsdom](https://github.com/jsdom/jsdom)                                        | DOM for DOMPurify on the server | MIT                   |
| [argon2](https://github.com/ranisalt/node-argon2)                              | Password hashing                | MIT                   |
| [jose](https://github.com/panva/jose)                                          | JWTs                            | MIT                   |
| [pino](https://getpino.io/), [pino-http](https://github.com/pinojs/pino-http)  | Logging                         | MIT                   |
| [zod](https://zod.dev/)                                                        | Config validation               | MIT                   |
| [commander](https://github.com/tj/commander.js)                                | CLI arguments                   | MIT                   |

And [Express](https://expressjs.com/) itself (peer dependency).

## More documentation

- [docs/architecture.md](./docs/architecture.md): how the packages fit
  together and why each dependency was chosen.
- [docs/threat-model.md](./docs/threat-model.md): attacks covered,
  assumptions, limits.
- [docs/interview-notes.md](./docs/interview-notes.md): every module in
  plain words, decisions and trade-offs, likely questions.
- [docs/results.md](./docs/results.md): before/after audit results.
- [docs/ci-security.md](./docs/ci-security.md) and
  [docs/releasing.md](./docs/releasing.md): CI, security scans, releases.

## Repository layout

| Path                      | Contents                                                          |
| ------------------------- | ----------------------------------------------------------------- |
| `packages/core`           | Config schema, defaults, merge logic, shared types                |
| `packages/express`        | The `websec()` middleware (published as `websec-kit`)             |
| `packages/frontend`       | Browser sanitizer, CSRF-aware fetch, safe links                   |
| `packages/cli`            | `websec init` and `websec audit` (published as `@websec-kit/cli`) |
| `examples/vulnerable-app` | Deliberately insecure demo (never deploy)                         |
| `examples/protected-app`  | Same app protected by websec-kit                                  |
| `tests/`                  | Attack simulations, workflow and documentation checks             |
| `docs/`                   | Architecture, threat model, interview notes, CI, results          |

## Try it yourself

After `npm ci` and `npm run build`, in three terminals:

```sh
npm start --workspace vulnerable-app     # http://127.0.0.1:3001, INTENTIONALLY INSECURE (loopback only)
npm run demo --workspace protected-app   # http://127.0.0.1:3002, the same routes with websec-kit
npm run test:attacks                     # every attack: exploits the first, fails on the second
```

The attack tests start their own copies of both apps, so the third command
also works on its own.

## Development

Requires Node.js 22 or newer: `websec-kit` itself declares `^22.22.2 || >=24.15.0`,
and the demo apps need `node:sqlite` (unflagged from 22.13.0; it prints an
`ExperimentalWarning`). CI runs on the newest Node 22 and Node 24
([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)); security scans are
described in [docs/ci-security.md](./docs/ci-security.md), and releases in
[docs/releasing.md](./docs/releasing.md).

```sh
npm install
npm run check          # build, lint, typecheck, package tests, workflow and docs tests
npm run test:attacks   # attack simulations against the demo apps (kept separate: about 30 s)
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE)
