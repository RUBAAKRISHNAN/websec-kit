# Threat model

This is the threat model for an Express app protected by websec-kit with
its defaults. It covers what the kit defends against, what it assumes, and
where it stops. It is a description of the design, not a certification:
the defences reduce risk; they do not make an app secure on their own.

## What is protected

- **User accounts:** passwords, sessions and tokens.
- **User data** behind the API: notes, profiles, anything a route returns.
- **The server's secrets:** `SESSION_SECRET`, `CSRF_SECRET`, `JWT_SECRET`.
- **Availability** against cheap, single-source floods (not against
  large-scale DoS).
- **Information about the server:** stack traces, file paths, framework
  and version banners.

## Who attacks, and from where

| Attacker                                    | Can                                                                                              |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Anonymous internet client                   | Send any HTTP request: any method, header, body, query string; many requests quickly.            |
| A malicious website a logged-in user visits | Make the user's browser send requests to the app, with the user's cookies (CSRF); frame the app. |
| A registered user                           | Everything a client can, with a valid session: guess other users' ids, send crafted input.       |
| Someone who stored content in the app       | Get HTML or script shown to other users (stored XSS).                                            |

**Trust boundaries:** the browser and everything in the request are
untrusted; the server process, its environment variables and the database
are trusted. A proxy in front of the app is trusted **only** if `trustProxy`
says so.

## Attacks covered, how, and where it is proven

Rows that link a file in `tests/attacks/` have an attack test that succeeds
against `examples/vulnerable-app` and fails against `examples/protected-app`;
the others are proven by unit tests.

| Attack                    | Mechanism                                                                                                                                                                                     | Proof                                                                                       |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| CSRF                      | Unsafe methods need a token in `x-csrf-token` (csrf-csrf, signed, bound to an anonymous browser id or your session id); cookies are `SameSite=Lax`.                                           | [csrf.test.ts](../tests/attacks/csrf.test.ts)                                               |
| Reflected XSS             | CSP without inline scripts; HTML in input cleaned by DOMPurify; the demo's own output escaping.                                                                                               | [xss-reflected.test.ts](../tests/attacks/xss-reflected.test.ts)                             |
| Stored XSS                | Same; stored values were cleaned on the way in.                                                                                                                                               | [xss-stored.test.ts](../tests/attacks/xss-stored.test.ts)                                   |
| NoSQL operator injection  | Keys starting with `$`, containing `.` or `[$` are refused with 400 `NOSQL_KEY_BLOCKED`.                                                                                                      | [nosql-injection.test.ts](../tests/attacks/nosql-injection.test.ts)                         |
| Prototype pollution       | `__proto__` at any depth and `constructor.prototype` paths in bodies, query and params are refused with 400 `PROTOTYPE_KEY_BLOCKED`.                                                          | [prototype-pollution.test.ts](../tests/attacks/prototype-pollution.test.ts)                 |
| Password guessing         | `authLimiter()`: 5 attempts per 15 minutes per IP, shared across all auth routes, successful attempts counted; fails closed (503) if a shared store is down (unit-tested in `store.test.ts`). | [brute-force.test.ts](../tests/attacks/brute-force.test.ts)                                 |
| Cross-origin reads        | No CORS origin allowed by default; `*` with credentials is a config error.                                                                                                                    | [cors.test.ts](../tests/attacks/cors.test.ts)                                               |
| Oversized bodies          | 100 kB JSON/form limits (413).                                                                                                                                                                | [oversized-body.test.ts](../tests/attacks/oversized-body.test.ts)                           |
| Information leaks         | Generic JSON errors (sent with `Cache-Control: no-store`), no stack traces, no `X-Powered-By`, headers on errors and 404s.                                                                    | [info-leak.test.ts](../tests/attacks/info-leak.test.ts)                                     |
| IDOR                      | `requireOwner()` compares the resource owner with `req.user.id` (403; missing resources 404 or 403).                                                                                          | [idor.test.ts](../tests/attacks/idor.test.ts)                                               |
| Weak password storage     | `hashPassword()`: argon2id, m=19 MiB, t=2, p=1, length capped at 1 KiB.                                                                                                                       | [weak-storage.test.ts](../tests/attacks/weak-storage.test.ts)                               |
| Powerful browser features | `Permissions-Policy` turns off camera, microphone, geolocation, payment, USB, serial, HID and others for the page and its frames.                                                             | unit tests: [permissionsPolicy.test.ts](../packages/express/test/permissionsPolicy.test.ts) |
| Clickjacking              | `frame-ancestors 'none'` and `X-Frame-Options: DENY`.                                                                                                                                         | unit tests: [headers.test.ts](../packages/express/test/headers.test.ts)                     |
| Faked client IP           | `X-Forwarded-For` ignored unless `trustProxy` is set; a warning when the setting looks wrong.                                                                                                 | [brute-force.test.ts](../tests/attacks/brute-force.test.ts) (spoofed header) and unit tests |
| JWT forgery               | One HMAC algorithm accepted (`none` and other algorithms fail); short expiry; optional issuer and audience.                                                                                   | unit tests in `packages/express/test`                                                       |
| Config mistakes           | Unknown keys and unsafe values rejected at startup; production refuses missing or short secrets and non-secure cookies.                                                                       | unit tests in `packages/core/test`                                                          |

## Assumptions

The defences above hold only if these are true:

1. **TLS is terminated correctly** in front of the app, and HTTP redirects
   to HTTPS. websec-kit sends HSTS but can't add TLS.
2. **`trustProxy` matches the real setup.** Too little trust and every
   client shares the proxy's IP; `true` lets anyone fake their IP.
3. **Secrets are random, at least 32 characters, and kept out of the
   repository** (environment or secret manager). Anyone with
   `JWT_SECRET` can sign valid tokens.
4. **`NODE_ENV` is not `development` or `test` in production** (those relax
   secrets and cookies). Unset counts as production.
5. **Routes use the helpers:** `requireAuth()` / `requireOwner()` for
   protected data, `validate()` for input, parameterized queries for SQL.
6. **Responses are encoded for their context** by the app's templates or
   framework. Input sanitizing is a second line of defence.
7. **One process, or a shared rate-limit store.** Without
   `rateLimit.store`, each instance counts separately.
8. **The app's own body parsers** (multer, `express.text()`) are covered by
   `guardBody()` where needed; websec only checks bodies it parsed.

## Limits and residual risks

Not covered at all:

- Business-logic flaws and missing authorization checks in routes
  (demonstrated in [limits.test.ts](../tests/attacks/limits.test.ts)).
- SQL injection through string-built queries (also in `limits.test.ts`);
  `websec audit` only flags likely spots.
- Server-side request forgery (SSRF).
- Leaked or weak secrets, stolen credentials, phishing.
- Host, network, container, database and cloud configuration.
- Prototype pollution through anything websec-kit does not parse (headers,
  a route's own parser without `guardBody()`, stored data).
- Distributed or application-level denial of service; slow-request attacks.
- Malicious or compromised dependencies beyond what `npm audit` knows.
- Session management, account lockout, MFA, password reset flows: the
  app's own responsibility.

Partial, by design:

- **Header not set:** `Cross-Origin-Embedder-Policy` (`require-corp` breaks
  cross-origin images and embeds for typical apps). The project's ZAP
  baseline scan raises no alert for it. Set it in your app or proxy if you
  need cross-origin isolation.
- **Permissions-Policy covers a fixed list** of powerful features (camera,
  microphone, geolocation, payment, USB and others); features it doesn't
  list keep the browser's defaults.
- **CSRF tokens come in a header by default.** Plain HTML forms can't send
  one; opt in to `csrf.bodyField` to accept the token from a form-encoded
  field (the header still wins; JSON and multipart bodies are never read).
  Trade-off: a custom header also forces a CORS preflight, a form field does
  not, so form-field requests rely on the double-submit cookie and SameSite.
- **CSRF tokens are bound to an anonymous browser id by default**, not to
  the login session; set `csrf.getSessionIdentifier` if you have sessions.
- **The HTML sanitizer** cleans markup and dangerous URL schemes. It does
  not make text safe inside an attribute or a script, and it skips fields
  named like passwords, secrets or tokens. The NodeGoat trial checked this:
  `" autofocus onfocus="alert(1)` contains no tag, so it is stored as-is
  and becomes script only where a template writes it unescaped into an
  attribute (NodeGoat turns swig's autoescape off). That is a context
  problem, not a sanitizer bypass: only output escaping fixes it, and CSP
  (`script-src-attr 'none'`) is the backstop. `<form>` and `<input>`
  are also kept (DOMPurify's default); CSP `form-action 'self'` stops a
  planted form from posting elsewhere. Tests:
  `packages/express/test/sanitizeContext.test.ts`.
- **No roles.** There is no role or permission model. `requireAuth()` only
  checks "logged in"; `requireOwner()` only compares one owner id. Admin-only
  routes and every other access rule stay the app's job (NodeGoat's
  `/benefits` stayed open to normal users).
- **Rate limits are per IP.** Attackers with many IPs can stay under them.
- **Logs** redact the configured paths only; anything logged under another
  name is written as-is.

## The kit's own supply chain

- Dependencies are pinned to exact versions, installed from a lockfile
  (`npm ci`), and checked weekly (`npm audit`, registry signatures,
  Dependabot).
- CI actions are pinned to commit SHAs and container images to digests;
  workflows have read-only permissions by default
  ([ci-security.md](./ci-security.md)).
- Releases are published only from a reviewed tag, with npm provenance and
  without a long-lived token ([releasing.md](./releasing.md)).

## Reporting a vulnerability

Please don't open a public issue. See [SECURITY.md](../SECURITY.md) for
private reporting.
