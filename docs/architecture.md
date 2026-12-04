# Architecture

websec-kit is a small monorepo of four published packages and two demo apps.
Each package has one job, and the only shared code is the config layer.

```mermaid
flowchart LR
  core["@websec-kit/core<br/>config schema, defaults, merge, resolveConfig"]
  express["websec-kit<br/>Express middleware + helpers"]
  frontend["@websec-kit/frontend<br/>browser helpers"]
  cli["websec (CLI)<br/>init + audit"]
  core --> express
  cli -. installs into your project .-> express
  frontend -. talks to (CSRF token, cookies) .-> express
```

| Package                | Depends on                                                                                                                                                                      | Used by                                        |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| `@websec-kit/core`     | `zod`                                                                                                                                                                           | `websec-kit` (the CLI test suite also uses it) |
| `websec-kit`           | `@websec-kit/core`, `helmet`, `cors`, `express-rate-limit`, `csrf-csrf`, `cookie-parser`, `hpp`, `dompurify`, `jsdom`, `argon2`, `jose`, `pino`, `pino-http`; Express as a peer | your server                                    |
| `@websec-kit/frontend` | `dompurify`, `jsdom` (always installed; only the Node build imports it)                                                                                                         | your browser code (or SSR)                     |
| `websec`               | `commander` only (no websec package at runtime: `init` installs `websec-kit` into your project)                                                                                 | you, on the command line or in CI              |

The four packages always share one version (changesets `fixed` group),
because `websec init` installs the exactly matching `websec-kit`.

## How a config becomes middleware

```text
websec(userConfig)
  └─ resolveConfig(userConfig)                       @websec-kit/core
       1. deepMerge(defaults, userConfig)            objects merge, arrays replace,
                                                     undefined never overrides,
                                                     __proto__/constructor refused
       2. websecConfigSchema (zod, strict objects)   every problem reported at once;
                                                     unknown keys (typos) are errors
       3. environment rules                          NODE_ENV -> strict or not;
                                                     secrets read and checked;
                                                     cookies.secure "auto" resolved
       4. hide secrets, deep-freeze                  secrets are non-enumerable and
                                                     print as [REDACTED]
  └─ createInstance(resolved)                        websec-kit
       an array of middleware, in a fixed order, plus the helpers
```

Everything is decided **at startup**. A bad config, a missing secret in
production or an invalid rate-limit store throws before the server accepts a
request, rather than failing on the first request (or never).

The frozen config is shared by every middleware through one context object
(`packages/express/src/context.ts`), which also holds the logger and the
function that sends blocked requests one JSON error shape
(`{ error: { code, message, requestId } }`).

## Why the middleware order is fixed

`packages/express/src/instance.ts` builds the array; most step files explain
their place in a "WHY HERE" comment. In short:

1. **Request context** (pino-http, request id, `trust proxy`) first, so
   every later step can log with the request id and the rate limiter sees
   the real client IP.
2. **Security headers** (helmet) before anything can fail, so 403, 413,
   429 and 500 responses carry them too.
3. **CORS** before any body is parsed: preflights are answered and ended
   here, and other requests get allow headers only for listed origins.
   CORS doesn't block a request on the server; the browser enforces it by
   withholding the response, and CSRF stops forged unsafe requests.
4. **Global rate limit** before bodies are parsed, so a flood is cheap to
   refuse.
5. **Body parsers** with size limits (413 when too large).
6. **Cookie parser**, needed by CSRF and signed cookies.
7. **Prototype keys, parameter pollution, NoSQL keys, HTML sanitizer**: input is cleaned
   once, before any route sees it.
8. **CSRF**: the last check before your routes.
9. Your routes.
10. **notFound and errorHandler**: Express only passes errors to handlers
    added after the route, so they go last (`websec.protect()` does it).

`tests/docs.test.ts` fails if this order and the README diagram drift
apart.

## Why each dependency

| Need                | Chosen                | Why (and what was not chosen)                                                                                                                                                                                                                                                                         |
| ------------------- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Headers             | `helmet`              | The standard for Express; each header is configurable.                                                                                                                                                                                                                                                |
| CORS                | `cors`                | The Express team's package. websec-kit adds the rules it lacks: no origin by default, no `*` with credentials.                                                                                                                                                                                        |
| Rate limits         | `express-rate-limit`  | Maintained, standard `RateLimit` headers, pluggable stores (Redis). It refuses one store object for two limiters, so `rateLimit.store` is a factory.                                                                                                                                                  |
| CSRF                | `csrf-csrf`           | Signed double-submit tokens without server state. `csurf` is deprecated.                                                                                                                                                                                                                              |
| Parameter pollution | `hpp`                 | Small and focused: repeated query parameters become one value.                                                                                                                                                                                                                                        |
| HTML sanitizing     | `dompurify` + `jsdom` | DOMPurify is the reference sanitizer. websec-kit creates its own private instance (lazily), instead of `isomorphic-dompurify`'s shared one, which any other code could weaken with `setConfig` or `addHook`. DOMPurify returns input unchanged when it can't run, so `isSupported` is always checked. |
| Passwords           | `argon2`              | argon2id is OWASP's first choice. bcrypt silently ignores bytes after 72; scrypt and PBKDF2 are weaker against GPUs at the same cost.                                                                                                                                                                 |
| JWTs                | `jose`                | Maintained, no dependencies, standard Web Crypto. Verification accepts exactly one configured algorithm, so `none` and algorithm-confusion tokens fail.                                                                                                                                               |
| Logging             | `pino`, `pino-http`   | Fast, structured JSON, and built-in redaction paths for credentials.                                                                                                                                                                                                                                  |
| Config              | `zod`                 | Strict object schemas reject typos; readable, path-based errors. `validate()` accepts any [Standard Schema](https://standardschema.dev) library, so users aren't tied to zod.                                                                                                                         |
| CLI                 | `commander`           | Small, no dependencies.                                                                                                                                                                                                                                                                               |

Each dependency is pinned to an exact version; Dependabot proposes updates.

## Frontend package

`@websec-kit/frontend` has two builds of the same source, chosen by the
`node` export condition: the browser build uses the page's `window` and
never imports jsdom; the Node build (for server-side rendering and tests)
uses a global `window` if the process already has one, and otherwise creates
a private jsdom window on first use. Under Trusted Types it uses its own policy
(`websec-sanitize`) so sanitized HTML can still be assigned.

## CLI

- `websec init` detects the project (module type, TypeScript, package
  manager, entry file), asks before installing, writes a commented
  `security.config.js` (`.ts` for TypeScript) and `.env.example`, and never overwrites or edits an
  existing file without a yes.
- `websec audit` runs static checks on the code (missing protections,
  hard-coded secrets, `eval`, SQL built from strings, `.env` handling,
  `NODE_ENV`, `npm audit`) and, with `--url`, live checks against a running
  server (headers, cookies, CORS, error leaks, HTTPS redirect, a short
  rate-limit burst). The
  score is a sum of checks, not a security rating.

## Build, test and release

- TypeScript, built with tsup into ESM and CommonJS with type declarations.
- `npm run check`: build, lint (type-aware ESLint), typecheck, unit tests,
  workflow-rule tests and the docs tests.
- `npm run test:attacks`: each attack runs against the vulnerable demo
  (must succeed) and the protected demo (must fail).
- CI, security scans and releases: [ci-security.md](./ci-security.md) and
  [releasing.md](./releasing.md).
