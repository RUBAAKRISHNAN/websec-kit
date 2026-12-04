# Interview notes

Plain-language notes on websec-kit: what every module does, the main design
decisions and their trade-offs, and questions an interviewer is likely to
ask, with short answers. For the big picture first, read
[architecture.md](./architecture.md); for limits,
[threat-model.md](./threat-model.md).

## The system in one paragraph

An Express app calls `websec()` once. The config layer (`@websec-kit/core`)
merges the user's settings over strict defaults, validates them, applies
production rules based on `NODE_ENV` and checks the secrets, all at
startup. The Express package then returns a fixed list of middleware
(request id, headers, CORS, rate limit, body limits, cookies, input
cleaning, CSRF) plus helpers for the things only routes can decide (login
rate limits, validation, ownership checks, cookies, passwords, JWTs). The
frontend package gives browser code matching tools (a CSRF-aware `fetch`,
an HTML sanitizer, safe links). The CLI sets a project up (`websec init`)
and scores it (`websec audit`). Two demo apps, one vulnerable and one
protected, plus attack tests, prove each protection works.

## Every module, in plain words

### `@websec-kit/core` (the config layer)

| Module             | What it does                                                                                                                                                                      |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `defaults.ts`      | The secure defaults, each with a comment saying why. Frozen so nothing can change them at runtime.                                                                                |
| `schema.ts`        | The zod schema: the single description of every option, its type and its safe range. Strict objects, so a typo is an error.                                                       |
| `validators.ts`    | Small checks the schema uses (origins, cookie paths, proxy addresses, header names), kept separate so each is easy to test.                                                       |
| `merge.ts`         | Merges the user's config over the defaults: objects merge, arrays replace, `undefined` never switches a default off, `__proto__` and friends are refused, input is never mutated. |
| `resolveConfig.ts` | The pipeline: merge, validate (every problem at once), decide strict mode from `NODE_ENV`, read and check secrets, hide them, deep-freeze.                                        |
| `errors.ts`        | `WebsecConfigError`: lists every problem with a readable path like `cors.origins[1]`.                                                                                             |
| `types.ts`         | TypeScript types derived from the schema, including `WebsecUserConfig` (everything optional).                                                                                     |
| `index.ts`         | The package entry: exports `defaults`, `resolveConfig`, the schema, the merge helpers and the types.                                                                              |

### `websec-kit` (Express)

| Module              | What it does                                                                                                                                                                                     |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `index.ts`          | The public entry: `websec()`, `websec.protect()`, the static helpers, password and JWT functions.                                                                                                |
| `instance.ts`       | Builds the middleware array in the fixed order and the helpers object.                                                                                                                           |
| `context.ts`        | What every step shares: the frozen config, the logger, the one JSON error shape, blocked-request logging.                                                                                        |
| `requestContext.ts` | Step 1: request id (generated unless a trusted header supplies one), pino-http request logging, Express `trust proxy`, a warning when proxy settings look wrong.                                 |
| `headers.ts`        | Step 2: helmet with the configured CSP, HSTS, frame, referrer and cross-origin headers; removes `X-Powered-By`.                                                                                  |
| `cors.ts`           | Step 3: exact-match origin allowlist; reflects only listed origins (with `Vary: Origin`).                                                                                                        |
| `rateLimit.ts`      | Step 4 and `authLimiter()`: express-rate-limit, optional shared store via a factory, `onStoreError` allow/block, sanity checks on store answers.                                                 |
| `body.ts`           | Step 5: JSON and form parsers with size limits (413).                                                                                                                                            |
| `sanitize.ts`       | Step 7: prototype-key blocking (`__proto__`, `constructor.prototype`), hpp (one value per parameter), NoSQL key blocking, HTML cleaning of string values; also `guardParams()` for route params. |
| `purify.ts`         | The private DOMPurify instance on its own jsdom window, created on first use.                                                                                                                    |
| `csrf.ts`           | Step 8: csrf-csrf double-submit tokens, bound to an anonymous signed browser id or your session id; `csrfToken()` and `csrfRoute()`.                                                             |
| `guardBody.ts`      | The prototype-key, NoSQL and HTML checks for bodies a route parses itself (multer, `express.text()`).                                                                                            |
| `validate.ts`       | `validate({ body, query, params })` with any Standard Schema library; parsed values replace the originals; 400 on failure.                                                                       |
| `access.ts`         | `requireAuth(verify)` (401 unless a user) and `requireOwner(getOwnerId)` (403 unless the owner; 404 or 403 when missing).                                                                        |
| `cookies.ts`        | `secureCookie()`: HttpOnly, Secure, SameSite and the `__Host-` prefix when allowed.                                                                                                              |
| `cspNonce.ts`       | `cspNonce()`: a fresh random nonce per response, added to that response's CSP.                                                                                                                   |
| `passwords.ts`      | `hashPassword`, `verifyPassword`, `needsRehash`: argon2id with OWASP parameters and a length cap.                                                                                                |
| `jwt.ts`            | `signToken` / `verifyToken`: jose, one HMAC algorithm, short expiry, optional issuer and audience.                                                                                               |
| `logger.ts`         | The pino logger (or a child of yours), with redaction paths.                                                                                                                                     |
| `errors.ts`         | Step 10: `notFound()` and `errorHandler()`: one JSON shape, no stack traces, generic 5xx messages in production.                                                                                 |

### `@websec-kit/frontend` (browser)

| Module                  | What it does                                                                                                                                                                                                                           |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sanitize.ts`           | `sanitizeHtml()` and `sanitizeToTrustedHTML()`: DOMPurify with safe defaults, safe links in the output.                                                                                                                                |
| `purify.ts`             | Its own private DOMPurify instance, so other code on the page can't weaken it.                                                                                                                                                         |
| `env/window.ts`         | Node build: uses a global `window` if the process has one, else creates a private jsdom window on first use.                                                                                                                           |
| `env/window.browser.ts` | Browser build: the page's own `window` (none in a worker, where sanitizing is refused).                                                                                                                                                |
| `url.ts`                | `safeUrl()`, `safeLinkProps()`, `isSameOrigin()`: parse URLs like the browser does, allow only listed protocols, else `BLANK_URL` (`about:blank`); `DEFAULT_LINK_PROTOCOLS` is the default list.                                       |
| `fetch.ts`              | `secureFetch` / `createSecureFetch()`: adds the CSRF header on unsafe methods, sends cookies only to allowed origins, refuses redirects while the token is attached, retries once on an expired token, times out (`SecureFetchError`). |
| `storage.ts`            | `safeStorage` / `createSafeStorage()`: localStorage wrapper that refuses token-like keys and JWT-like values (`SafeStorageError`).                                                                                                     |
| `csp.ts`                | `getCspNonce()` reads the server's nonce from the page; `createTrustedTypesPolicy()` makes a Trusted Types policy that sanitizes.                                                                                                      |
| `trustedTypes.ts`       | The Trusted Types plumbing shared by the above.                                                                                                                                                                                        |
| `index.ts`              | The package entry: re-exports everything above.                                                                                                                                                                                        |

### `websec` (CLI)

| Module                              | What it does                                                                                                            |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `cli.ts`, `index.ts`                | Command-line parsing (commander) and exit codes.                                                                        |
| `deps.ts`                           | Everything that touches the outside world (printing, prompts, processes, HTTP) in one object, so tests use fakes.       |
| `init/detect.ts`                    | Finds the module type, TypeScript, package manager and entry file.                                                      |
| `init/templates.ts`                 | The generated `security.config.js` (`.ts` for TypeScript), `.env.example` and the wiring lines.                         |
| `init/safeFs.ts`                    | Writes only inside the project, never through a symlink, never overwrites without a yes.                                |
| `init/init.ts`                      | The `websec init` flow.                                                                                                 |
| `gitignore.ts`                      | A cautious `.gitignore` reader for when git can't answer.                                                               |
| `audit/files.ts`                    | Reads the project's text files once (skips `node_modules`, symlinks, files over 1 MB).                                  |
| `audit/static/protections.ts`       | Express app without security headers, rate limiting or CSRF protection.                                                 |
| `audit/static/secrets.ts`           | Hard-coded secrets and keys in the code.                                                                                |
| `audit/static/evalUse.ts`           | `eval`, `new Function` and the `vm` module (not a sandbox).                                                             |
| `audit/static/sqlStrings.ts`        | SQL that looks built from strings (a hint, not proof).                                                                  |
| `audit/static/envFiles.ts`          | `.env` committed or not ignored by git.                                                                                 |
| `audit/static/nodeEnv.ts`           | `NODE_ENV=production` missing or hard-coded.                                                                            |
| `audit/static/dependencies.ts`      | Runs `npm audit` when there is a lockfile.                                                                              |
| `audit/live/live.ts`                | Checks against a running server you own: headers, cookies, CORS, error leaks, HTTPS redirect, a short rate-limit burst. |
| `audit/score.ts`                    | 100 minus 25/10/5/2 per failing check (critical/high/medium/low), each check counted once.                              |
| `audit/report.ts`, `audit/audit.ts` | Runs the checks and prints the report (or JSON).                                                                        |
| `audit/types.ts`                    | The shapes shared by the checks: a finding (id, severity, title, detail, fix, location) and a skipped check.            |
| `errors.ts`, `version.ts`           | User-facing errors (exit 2, no stack); the version `init` installs.                                                     |

## Design decisions and trade-offs

| Decision                                                                                                                   | Why                                                                                                       | Trade-off                                                                         |
| -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| **Fail closed on `NODE_ENV`**: only `development` and `test` relax rules.                                                  | A server deployed with `NODE_ENV` unset or misspelt gets production rules, not weak ones.                 | Local runs need `NODE_ENV=development`, or real secrets.                          |
| **Everything checked at startup.**                                                                                         | Config mistakes surface on deploy, not on the first attack.                                               | A bad config stops the server. That is the point, but it surprises people.        |
| **Strict schema: unknown keys are errors.**                                                                                | A typo like `crossOriginOpenerPolcy` would otherwise silently keep (or drop) a protection.                | Upgrades that remove an option are breaking changes.                              |
| **Arrays replace instead of merging.**                                                                                     | You must be able to remove a default (a CSP source, a CORS method).                                       | To add one item you repeat the defaults.                                          |
| **Fixed middleware order.**                                                                                                | Order is a security property (headers on errors, limits before parsing, cleaning before CSRF and routes). | Less flexible; custom parsers need `guardBody()`.                                 |
| **Rate-limit store is a factory.**                                                                                         | express-rate-limit refuses one store for two limiters; separate prefixes keep counts apart.               | Slightly unusual API.                                                             |
| **Global limiter fails open, auth limiter fails closed.**                                                                  | A Redis outage shouldn't take the site down, but must not allow unlimited password guessing.              | Logins return 503 while the store is down.                                        |
| **Private DOMPurify instances.**                                                                                           | The shared default instance can be widened by any library's `setConfig()` or hooks.                       | jsdom is a large dependency on the server.                                        |
| **CSRF token in a header only.**                                                                                           | Simplest form of double-submit that works with JSON APIs and CORS preflights.                             | Plain HTML forms without JavaScript need a small script.                          |
| **One JWT algorithm, HMAC only.**                                                                                          | Blocks `alg: none` and algorithm-confusion attacks; one shared secret is simple.                          | No public-key verification for third parties.                                     |
| **Sanitize input and still require output encoding.**                                                                      | Defence in depth: cleaning input catches stored XSS early.                                                | It can change user data (markup is removed); it's not a replacement for encoding. |
| **Helpers for access control instead of automatic checks.**                                                                | Only the app knows who owns what.                                                                         | Forgetting `requireOwner()` leaves a route open (shown in the limits test).       |
| **No dead switches:** `cookies.enabled`, `access.enabled` and `validation.enabled` were removed (passing one is an error). | A setting must never look like it switched a protection off when it didn't.                               | Old configs that set them must delete the line.                                   |
| **Trusted publishing, no npm token.**                                                                                      | No long-lived secret to steal; provenance links each package to its build.                                | First publish must be done another way; needs npm 11.5.1+.                        |

## Likely interview questions

**1. What does websec-kit do, in one sentence?**
It puts the standard web protections into an Express app in one call, in
the right order, with safe defaults, using well-known packages.

**2. Why not just use helmet?**
helmet only sets headers. CSRF, rate limits, body limits, input cleaning,
safe errors, password hashing and config validation are separate problems;
websec-kit wires them together and checks the config.

**3. Why does the middleware order matter?**
Each step relies on earlier ones: rate limiting needs the real IP, so trust
proxy comes first; headers must be set before anything can fail; floods
should be refused before parsing bodies; input is cleaned before routes; the
error handler must come after the routes or Express never calls it.

**4. Why CSRF tokens if cookies are already `SameSite=Lax`?**
Lax still sends cookies on top-level GET navigations and doesn't help when
an attacker controls a sibling subdomain (same site). Older browsers ignore
SameSite. Tokens are the main defence; SameSite is a second layer.

**5. How does the double-submit CSRF check work?**
The server sets a signed cookie and gives the page a matching token; unsafe
requests must send the token in a header. Another site can make the browser
send the cookie but can't read it or the token, so it can't add the header.

**6. Why argon2id, and why those parameters?**
It's memory-hard, so GPU guessing is expensive, and it's OWASP's first
choice. m=19 MiB, t=2, p=1 is OWASP's minimum recommended setting. bcrypt
silently truncates at 72 bytes.

**7. Why cap password length?**
Hashing cost grows with input; a megabyte "password" is a cheap DoS. 1 KiB
is longer than any real passphrase.

**8. What's wrong with JWTs in localStorage?**
Any script on the page can read localStorage, so one XSS bug steals the
token. HttpOnly cookies can't be read by script. `safeStorage` refuses
token-like keys and values.

**9. How do you stop `alg: none` attacks?**
`verifyToken` accepts exactly one configured algorithm, so a token with
`none` or a different algorithm fails before its claims are trusted.

**10. Why is `trustProxy` false by default?**
If the app trusts `X-Forwarded-For` without a proxy in front, any client
can pick their IP and escape the rate limiter. Behind a proxy, set the
number of hops.

**11. What happens when Redis (the rate-limit store) goes down?**
The global limiter lets requests through (logged) so the site stays up; the
auth limiter refuses logins with 503 so password guessing stays blocked.

**12. Why sanitize input if you also encode output?**
Defence in depth: it stops stored XSS payloads early and protects code that
forgot to encode. But sanitizing doesn't make text safe in every context
(attributes, scripts), so encoding is still required.

**13. Why a private DOMPurify instance?**
The default instance is shared by the whole process or page; any library
calling `setConfig()` or `addHook()` could widen what it allows.

**14. What is a CSP nonce and when do you need one?**
A random value, new per response, that lets one specific inline script run
under a CSP that otherwise forbids inline scripts. Reusing a nonce would let
injected scripts run too.

**15. How does the NoSQL injection check work?**
MongoDB treats keys like `$gt` as operators, so `{"password": {"$gt": ""}}`
matches any password. websec refuses keys starting with `$` or containing
`.` with 400.

**16. Does websec-kit stop SQL injection?**
No. Only parameterized queries do. The limits test shows input that passes
every check still breaking a concatenated query. `websec audit` flags
likely string-built SQL.

**17. What is IDOR and how do you handle it?**
Insecure direct object reference: changing `/notes/1` to `/notes/2` shows
another user's note. `requireOwner()` compares the owner with the logged-in
user, but the route has to use it.

**18. Why fail closed when `NODE_ENV` is unset?**
Forgetting to set it is common. Failing open would deploy with temporary
secrets and non-secure cookies; failing closed refuses to start until
secrets are set.

**19. How are secrets kept out of logs?**
They come only from environment variables, are attached to the config as a
hidden property that prints as `[REDACTED]`, and pino redacts credential
paths in requests.

**20. Why reject unknown config keys?**
A misspelt option would be ignored and the protection silently stays at
whatever it was. Rejecting it at startup turns a silent bug into an error.

**21. How do you know the protections work?**
Attack tests: each one exploits the vulnerable demo and must fail against
the protected demo. Unit tests cover each module (about 97% statement
coverage), and `websec audit` scores both apps (24 before, 93 after).

**22. What does websec-kit not protect against?**
Business logic, missing authorization checks, SQL built from strings, SSRF,
leaked secrets, phishing, host hardening and large DoS. See the README.

**23. Why is the CI so locked down?**
Workflows are code that runs with access to the repository and publishing
rights. Read-only permissions, pinned actions, no secrets in pull requests
and a reviewed environment for publishing limit what a malicious pull
request or a compromised action could do.

**24. What is npm provenance?**
A signed statement, created during the CI build, that a package version was
built from a specific commit and workflow. Users can check that the
published code came from the public repository.

**25. What would you do next?**
Publish 0.1.0,
make the release recovery automatic, and add a real session store example.
