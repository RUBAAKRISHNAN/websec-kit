# websec-kit

Security middleware for Express 4.21+ and 5 with strong defaults. One call
adds security headers, CORS, rate limiting, body size limits, parameter
pollution protection, NoSQL-operator and prototype-pollution key blocking,
input sanitizing, a restrictive Permissions-Policy, CSRF
protection, request ids and safe logging, in a fixed and tested order.

It is built only from well-known packages: `helmet`, `cors`,
`express-rate-limit`, `csrf-csrf`, `cookie-parser`, `hpp`,
`dompurify` (with `jsdom`), `argon2`, `jose` and `pino`. It defends against the
most common web attacks by default. It does **not** make an application
"unhackable": your own authorization checks, output encoding and
dependency updates still matter.

> Status: early development (0.x): the API may change before 1.0.

## Install

```sh
npm install websec-kit express
```

## In short

- **What it is:** Express middleware that adds the common web protections
  in one call, plus helpers (`validate`, `requireAuth`, `authLimiter`,
  `hashPassword`...).
- **Install:** `npm install websec-kit` (Express 4.21+ or 5 is a peer
  dependency).
- **Use:**

```js
const { websec } = require("websec-kit");
const security = websec(); // headers, CORS, rate limits, CSRF, input checks
app.use(security);
app.use(security.errorHandler()); // after your routes
```

Full documentation: the [project README](https://github.com/RUBAAKRISHNAN/websec-kit#readme).

## Minimal example

<!-- readme-example: start -->

```js
import express from "express";
import * as z from "zod";
import { websec } from "websec-kit";

const app = express();

// Checks the config and secrets now, at startup, and fails with a clear message.
const security = websec();
app.use(security); // steps 1-8, in a fixed order

// A browser app first fetches a CSRF token and sends it as the x-csrf-token header.
app.get("/csrf-token", security.csrfRoute());

app.post(
  "/login",
  security.authLimiter(), // 5 attempts per 15 minutes per IP
  security.validate({ body: z.object({ email: z.email(), password: z.string().min(8) }) }),
  (req, res) => {
    res.json({ welcome: req.body.email });
  },
);

// After all routes: JSON 404, then the error handler LAST.
app.use(security.notFound());
app.use(security.errorHandler());

app.listen(3000);
```

<!-- readme-example: end -->

Run it with `NODE_ENV=development` for local work. In production
(`NODE_ENV=production`, or `NODE_ENV` unset) `SESSION_SECRET`, `CSRF_SECRET`
and `JWT_SECRET` must each be set to at least 32 random characters, or
`websec()` throws at startup.

This example is run by the test suite (`test/readme.test.ts`), so it stays correct.

In TypeScript, a config kept in its own file can be checked with the
exported `WebsecUserConfig` type (every field optional; anything left out
keeps its secure default):

```ts
import type { WebsecUserConfig } from "websec-kit";

export default {
  cors: { origins: ["https://app.example.com"] },
} satisfies WebsecUserConfig;
```

## Where the error handler goes

Express runs error handlers in the order they are added, and only for routes
added **before** them. Put `security.notFound()` and `security.errorHandler()`
after every route. If you mount the error handler first, errors fall through
to Express's default handler, which prints stack traces in development.

In strict mode websec also sets Express's own `env` setting to
`"production"` (which turns off stack traces in Express's fallback error
page). Middleware can only do that when the first request arrives, so with
the manual form, set `NODE_ENV=production` in deployment, as Express itself
expects. `websec.protect()` sets it immediately.

`websec.protect()` puts everything in the right place for you:

```js
const app = express();
websec.protect(app, (app, security) => {
  app.get("/csrf-token", security.csrfRoute());
  app.get("/", (req, res) => res.send("hello"));
});
```

## The middleware order

| #   | Step                                                     | Why here                                             |
| --- | -------------------------------------------------------- | ---------------------------------------------------- |
| 1   | `requestContext` (pino-http)                             | Every later step logs with the request id.           |
| 2   | `securityHeaders` (helmet)                               | Even blocked and error responses get the headers.    |
| 3   | `corsPolicy` (cors)                                      | Foreign origins are refused before any work is done. |
| 4   | `globalRateLimit`                                        | Floods are refused before bodies are parsed.         |
| 5   | `jsonBody`, `urlencodedBody`                             | Size-limited parsing; too large = 413.               |
| 6   | `cookies` (cookie-parser)                                | CSRF reads its cookies here.                         |
| 7   | `parameterPollution`, `noSqlKeyBlocker`, `htmlSanitizer` | Clean input before any route sees it.                |
| 8   | `csrfProtection` (csrf-csrf)                             | Last check before your routes.                       |
| 9   | your routes                                              |                                                      |
| 10  | `notFound()`, `errorHandler()`                           | One JSON error shape, no stack traces.               |

## Helpers

| Helper                                          | What it does                                                                                                                                      |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `security.authLimiter()`                        | Strict limiter for login, signup and password reset. One shared count for every route that uses it.                                               |
| `security.guardBody(options?)`                  | Prototype-key, NoSQL and HTML checks for bodies read by a route's own parser (see "Custom body parsers").                                         |
| `security.validate({ body, query, params })`    | Validates with any [Standard Schema](https://standardschema.dev) library (zod, valibot, arktype). The parsed values replace the originals.        |
| `security.requireAuth(verify)`                  | 401 unless `verify(req)` returns a user; sets `req.user`.                                                                                         |
| `security.requireOwner(getOwnerId)`             | 403 unless the resource's owner is `req.user.id`.                                                                                                 |
| `security.guardParams()`                        | Checks route params (global middleware runs before Express fills `req.params`).                                                                   |
| `security.secureCookie(res, name, value)`       | HttpOnly, Secure, SameSite and the `__Host-` prefix when allowed; marks the response `Cache-Control: no-store` (set your own after it if needed). |
| `security.cspNonce()`                           | A fresh CSP nonce in `res.locals.nonce` for inline scripts on one page.                                                                           |
| `security.csrfRoute()` / `csrfToken(req, res)`  | Hands out CSRF tokens.                                                                                                                            |
| `hashPassword`, `verifyPassword`, `needsRehash` | argon2id with OWASP's parameters (m=19 MiB, t=2, p=1).                                                                                            |
| `signToken`, `verifyToken`                      | Short-lived HS256 JWTs (jose). Only the configured algorithm is accepted.                                                                         |

The same helpers are available as `websec.authLimiter()` and so on. They use
the most recent `websec()` call.

## Custom body parsers

websec's built-in checks only see bodies read by its own JSON and form
parsers. A route with its own parser (`express.text()`, `express.raw()`,
multer, JSON with a vendor content type) must add `guardBody()` **after**
that parser:

```js
import multer from "multer";

const upload = multer({ dest: "uploads/" });

app.post("/notes", express.text(), security.guardBody(), (req, res) => {
  // req.body is the cleaned text
});

app.post("/avatar", upload.single("avatar"), security.guardBody(), (req, res) => {
  // req.file.originalname passed the file-name checks below
});
```

What it does:

- strings and nested objects/arrays get the same NoSQL-key check and HTML
  cleaning as the global stack (password, secret and token fields are left
  exactly as sent);
- uploaded file **names** get `400 BODY_REJECTED` when, after Unicode NFKC
  normalization, they contain `/`, `\` or look-alike slashes, `..`, `:`,
  control characters (C0 and C1, including NUL) or bidi controls (which can
  disguise `.exe` as `.pdf`), end in a dot or space, are empty, or are a
  Windows device name (`CON`, `NUL`, `COM1.txt`...). It reads the name
  fields of multer (`req.file`, `req.files`), express-fileupload and
  formidable (`name`, `originalFilename`). File contents are never read.
  This is a safety net: still never build a storage path from a
  client-supplied name;
- a binary body (`express.raw()`: `Buffer`, typed arrays, `ArrayBuffer`) is
  passed on untouched (logged once at `info`);
- a body nested more than 256 levels deep gets `400 BODY_REJECTED` instead
  of being let through unchecked (the global stack does the same). Objects
  that appear twice, or contain themselves (possible with custom parsers),
  are checked once.

**Parse first, then guard.** If a route reads `express.text()` and calls
`JSON.parse` itself inside the handler, guardBody only saw a string, so the
NoSQL-key check never ran on the parsed object. Use a JSON parser for that
content type (`express.json({ type: "application/vnd.app+json" })`) before
`guardBody()` instead.

Options can only turn checks off for that route, never on:
`security.guardBody({ html: false, noSqlKeys: false, prototypeKeys: false, files: false })`.

## Sharing rate limits between servers

With one server, the default in-memory counts are fine. With several
instances behind a load balancer, each would count separately, so give
websec a shared store. `rateLimit.store` is a **function** that returns a
new store: express-rate-limit does not allow one store object to be shared
by two limiters, so websec calls it once for the global limiter and once
for the auth limiter. websec also adds its own key prefix
(`websec:global:` / `websec:auth:`), so the two counts never mix.

Example with [`rate-limit-redis`](https://github.com/express-rate-limit/rate-limit-redis)
(maintained by the express-rate-limit team; websec-kit does not install it):

```js
import { createClient } from "redis";
import { RedisStore } from "rate-limit-redis";

const client = createClient({ url: process.env.REDIS_URL });
await client.connect();

const security = websec({
  rateLimit: {
    store: ({ prefix }) =>
      new RedisStore({ sendCommand: (...args) => client.sendCommand(args), prefix }),
  },
});
```

If the store fails (Redis down), `onStoreError` decides:

| Limiter                | Default   | Meaning                                                             |
| ---------------------- | --------- | ------------------------------------------------------------------- |
| `rateLimit.global`     | `"allow"` | Requests pass without limiting, so the site stays up.               |
| `rateLimit.authRoutes` | `"block"` | Logins get `503 RATE_LIMIT_UNAVAILABLE`, so guessing stays blocked. |

A store "fails" when a call throws or rejects, and also when `increment()`
answers something that isn't a count (NaN, `null`, a string, a negative
number), because such an answer would otherwise switch the limit off
silently. A rejected `init()` is logged rather than crashing the process.
Failures are logged at most once a minute per limiter. In strict mode
without a store, websec notes once at startup that limits are per-process.

## Things to know

- **CSRF and logins.** By default a CSRF token is bound to an anonymous,
  signed browser id cookie, not to the logged-in user, and logging in or out
  does not change it. If your app has sessions, set
  `csrf.getSessionIdentifier: (req) => req.session.id` (or similar) to bind
  tokens to the session.
- **Proxies.** `trustProxy` is `false` by default, so `X-Forwarded-For` is
  ignored and clients can't fake their IP. Behind a load balancer, set it to
  the number of proxy hops (for example `1`). websec-kit logs a warning when
  the setting looks wrong.
- **Several servers.** Without `rateLimit.store`, rate limits are counted in
  memory per process (see "Sharing rate limits between servers").
- **Sanitizing is a second line of defence.** Input HTML is cleaned with
  DOMPurify, but the real fix for XSS is encoding output in your templates.
- **Route params** are checked only by `validate({ params })` or
  `guardParams()`, because Express fills `req.params` after global middleware.
- **Bodies websec does not parse are not checked.** The NoSQL and HTML steps
  see only what websec's own JSON and form parsers read. A body parsed later
  (a route-level `express.text()`, multer, or your own parser when
  `bodyLimit.enabled` is false) skips them. websec warns at startup when
  `bodyLimit` is off.
- **What the HTML sanitizer covers.** It cleans values that contain markup,
  and empties whole `javascript:`, `vbscript:` and `data:text/html` URLs. It
  does not make text safe inside an HTML attribute or a script, and it does
  not touch fields named like passwords, secrets or tokens (those must stay
  exact). Encode output for the place you put it.
- **Unknown fields.** `validate()` returns what your schema library outputs.
  zod's `z.object()` already drops unknown keys; `validation.stripUnknown:
false` makes websec reject unknown top-level keys instead.
- **CSRF tokens come from a header only** (`x-csrf-token`). Classic HTML
  `<form>` posts without JavaScript can't send one; such forms need a small
  script, or that path in `csrf.ignorePaths` with another defence.
- **One auth counter.** Every route that uses `authLimiter()` shares one
  count per client, so 5 attempts means 5 across login, signup and reset.
- **`trustProxy: true`** trusts every `X-Forwarded-For` hop, so anyone can
  fake their IP. Use the number of proxy hops instead.

## License

MIT
