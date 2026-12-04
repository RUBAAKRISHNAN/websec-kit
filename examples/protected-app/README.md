# protected-app

The same routes as [`vulnerable-app`](../vulnerable-app), written the way
the [websec-kit README](../../packages/express/README.md) teaches. The
attack tests in [`tests/attacks`](../../tests/attacks) run every attack
against both apps: each attack must succeed on the vulnerable app and fail
here.

## Run it

```sh
npm run build                                # once, for the workspace packages
npm run demo --workspace protected-app       # local demo on http://127.0.0.1:3002
```

`demo` runs in development mode so it needs no secrets. To run it the way
it would run in production (strict mode), set these, then `npm start
--workspace protected-app`:

| Variable         | Value                                   |
| ---------------- | --------------------------------------- |
| `NODE_ENV`       | `production`                            |
| `SESSION_SECRET` | 32+ random characters                   |
| `CSRF_SECRET`    | 32+ random characters (a different one) |
| `JWT_SECRET`     | 32+ random characters (a different one) |

Generate each secret with:

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

The attack tests run it in strict mode with fresh random test secrets.
Node prints an `ExperimentalWarning` for `node:sqlite`; that is expected.

## What protects each route

| Attack                     | What stops it here                                                                                                                                                                                                 |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| SQL injection              | **Parameterized queries.** websec-kit's validation and logging are only a second layer: they don't make string-built SQL safe.                                                                                     |
| NoSQL operator injection   | websec blocks `$` keys before any route (`400 NOSQL_KEY_BLOCKED`, logged); the schema only accepts strings.                                                                                                        |
| Password guessing          | `security.authLimiter()`: 5 attempts per 15 minutes per IP, then `429`. `X-Forwarded-For` is ignored (websec's default `trustProxy: false`).                                                                       |
| Weak password storage      | `hashPassword()` / `verifyPassword()` (argon2id, random salt).                                                                                                                                                     |
| Session theft or guessing  | A random 32-byte server-side session id in a `secureCookie()` (HttpOnly, SameSite; in strict mode also Secure and `__Host-`, and only `__Host-sid` is read); a new id at login; sessions end after 2 hours unused. |
| Stored and reflected XSS   | websec cleans HTML in input; comments are rendered with `sanitizeHtml()` from `@websec-kit/frontend`; names are escaped.                                                                                           |
| CSRF                       | websec's CSRF check on every POST; tokens are bound to the session. The page gets a token from `/csrf-token` (`public/client.js`).                                                                                 |
| IDOR                       | `security.requireOwner()` on `/notes/:id`.                                                                                                                                                                         |
| Error details, fingerprint | `security.errorHandler()` (generic JSON errors); no `X-Powered-By`; security headers on every response, 404s included.                                                                                             |
| CORS                       | No origins are allowed until you list them (`cors.origins`).                                                                                                                                                       |
| Oversized bodies           | 100 kB body limit (`413`).                                                                                                                                                                                         |
| Account enumeration        | Login checks a dummy argon2id hash for unknown names, so timing doesn't reveal them. Signup answers `409` for a taken name (as any open signup must); the auth limiter keeps that slow.                            |

`security.guardBody()` is not used: every route here reads its body with
websec's own parsers, which already run the NoSQL and HTML checks. A route
with its own parser (`express.text()`, multer, ...) would need it, placed
right after that parser.

## What the kit does NOT do for you

`tests/attacks/limits.test.ts` documents two mistakes websec-kit cannot
catch. It turns on two test-only routes (`createApp({ limitsDemo: true })`,
never on by default):

- A route that forgets `requireOwner()` still lets any logged-in user read
  any note. The kit can't know who owns your data.
- A route that builds SQL by concatenation is still injectable, even with
  validated input: `' UNION SELECT ...` is a perfectly valid short string.

Other limits of this demo: the auth limiter counts per IP, not per
account, so guessing spread over many IPs isn't slowed; note ids can be told
apart (`404` missing vs `403` someone else's); the session store is in
memory (capped at 10 000, least recently used dropped first).

So: always use parameterized queries, and check ownership on every route
that reads or changes someone's data.
