# websec-kit

## 0.1.1

### Patch Changes

- 22d6504: READMEs: published on npm (status lines updated, npm badge); the CLI
  package is `@websec-kit/cli`, the command is still `websec`.
- Updated dependencies [22d6504]
  - @websec-kit/core@0.1.1

## 0.1.0

### Minor Changes

- c4d2cdb: New opt-in `csrf.bodyField` (off by default): also read the CSRF token from
  a named field of a form-encoded body, for server-rendered `<form method="post">`
  pages, which cannot send the `x-csrf-token` header. The header still wins;
  JSON and multipart bodies are never read; a repeated field counts by its
  last value (default hpp guard), which must still be a valid token; the field
  is removed from form bodies after a successful check. Found by the
  NodeGoat trial (every form answered 403).
- 75791b2: First release (0.1.0). All four packages are released together with the same
  version.

  - `websec-kit`: Express middleware with strong defaults: security headers,
    CORS, body limits, NoSQL-key and HTML input checks, CSRF, rate limits,
    validation, access control helpers, secure cookies, argon2id passwords and
    safe error handling.
  - `@websec-kit/core`: the shared configuration and its validation.
  - `@websec-kit/frontend`: browser helpers: HTML sanitizing, safe links,
    `secureFetch` with CSRF tokens, safe storage and CSP helpers.
  - `websec`: the CLI: `websec init` and `websec audit`.

  Early development: the API may change before 1.0.

- 7428055: New opt-in `rateLimit.global.skip` (no default): a function `(req) => boolean`;
  requests it returns exactly `true` for are not counted by the global limiter
  (for example static assets), and still get every other protection. A
  throwing function counts the request. The auth limiter has no skip. The
  README also documents serving static files before `websec()`. Found by the
  NodeGoat trial (429 after about eight page views, because each page loads
  8 to 13 assets).
- 92806cd: Responses that must not be cached now say so: every websec error response
  (404, blocked requests, 413/415, 500) and every response that sets a cookie
  through `secureCookie()` is sent with `Cache-Control: no-store`, so no
  browser or shared cache keeps an error or replays a `Set-Cookie` to another
  visitor. An app can still set its own `Cache-Control` after
  `secureCookie()`. Found by the ZAP baseline scan (rule 10049).
- 4050b52: Send a restrictive `Permissions-Policy` by default: accelerometer,
  ambient-light-sensor, bluetooth, camera, display-capture, geolocation,
  gyroscope, hid, idle-detection, magnetometer, microphone, midi, payment,
  screen-wake-lock, serial, usb and xr-spatial-tracking are turned off.
  New option `headers.permissionsPolicy` (`enabled`, `features`); re-enable
  one feature with `features: { geolocation: ["self"] }`. `websec init`
  writes the option into new config files.
- 10220f3: Refuse prototype-pollution keys. Request bodies, query strings and
  `guardParams()` values containing `__proto__` (at any depth, also inside
  arrays) or a `constructor.prototype` path now get 400
  `PROTOTYPE_KEY_BLOCKED`, logged with that reason. `guardBody()` checks
  them too. New option `sanitize.prototypeKeys.enabled` (default `true`);
  `guardBody({ prototypeKeys: false })` skips the check for one route.
- bf8948e: Removed `cookies.enabled`, `access.enabled` and `validation.enabled`. They were
  accepted but never switched anything off. Passing one now fails at startup
  with "was removed in 0.1.0"; delete the line from your config.

### Patch Changes

- 63a639a: `signToken()` and `verifyToken()` now use a claims type declared in
  websec-kit (same shape as jose's `JWTPayload`), so the CommonJS type
  declarations no longer import from the ESM-only `jose`. TypeScript
  projects that compile to CommonJS with `node16` resolution failed with
  TS1479 before.
- 96e894d: Publishing metadata: keywords, homepage, bugs, author, engines and
  `publishConfig` (public access, npm provenance) on every package; each
  tarball now ships its README and LICENSE. Source maps are no longer built
  or shipped (they pointed at sources that are not published).
- Updated dependencies [c4d2cdb]
- Updated dependencies [75791b2]
- Updated dependencies [7428055]
- Updated dependencies [4050b52]
- Updated dependencies [10220f3]
- Updated dependencies [96e894d]
- Updated dependencies [bf8948e]
  - @websec-kit/core@0.1.0
