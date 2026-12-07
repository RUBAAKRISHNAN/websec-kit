# @websec-kit/cli

## 0.1.1

### Patch Changes

- 22d6504: READMEs: published on npm (status lines updated, npm badge); the CLI
  package is `@websec-kit/cli`, the command is still `websec`.

## 0.1.0

### Minor Changes

- 3335ff7: `websec audit --json` now also lists `passed` (the checks that ran
  completely and found nothing, e.g. `secrets`, `headers`, `rate-limit`) and
  `notChecked` (risks the tool cannot see at all: password storage, session
  fixation, access control and roles, open redirects, SSRF, business logic).
  The terminal report shows both in one line each. In the NodeGoat trial the
  score rose from 0 to 36 while every one of those was still open.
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

- 4050b52: Send a restrictive `Permissions-Policy` by default: accelerometer,
  ambient-light-sensor, bluetooth, camera, display-capture, geolocation,
  gyroscope, hid, idle-detection, magnetometer, microphone, midi, payment,
  screen-wake-lock, serial, usb and xr-spatial-tracking are turned off.
  New option `headers.permissionsPolicy` (`enabled`, `features`); re-enable
  one feature with `features: { geolocation: ["self"] }`. `websec init`
  writes the option into new config files.

### Patch Changes

- ffe375b: `websec audit` now also flags hard-coded values under key-style names such
  as `cryptoKey`, `encryptionKey`, `signing_key`, `SESSION_KEY`, `cookieKey`,
  `hmacKey` and `masterKey` (NodeGoat's `cryptoKey` was missed). Values that
  are file paths (`./keys/server.pem`, `/etc/app/crypto.key`) are not treated
  as secrets.
- b587008: `websec audit` no longer reports "NODE_ENV=production is not set anywhere"
  when it is set in a root `app.json` (`env.NODE_ENV`, plain or `{ value }`),
  a `Procfile`, or a real `.env` / `.env.production` file. Templates such as
  `.env.example` still don't count. Found by the NodeGoat trial (its
  `app.json` sets production).
- df75bb2: `websec audit` reports `passed` more carefully: no static check is listed as
  passed when the scan stopped at 5000 files, `headers` is not passed on plain
  http (HSTS unchecked), and `cookies` is not passed when the page set no
  cookie. NODE_ENV detection now reads only `.env` and `.env.production`
  (not `.env.local`, `.env.development`, `.env.test`) and accepts an inline
  `# comment`. Key-file paths are recognised only with a key-file extension,
  so a base64 secret starting with `/` is still flagged.
- 24c20f0: On Windows, npm (`npm.cmd`) now runs as one checked command line instead of
  a shell plus an argument array, so Node 24 no longer prints the DEP0190
  deprecation warning during `websec audit` and `websec init`. Arguments are
  still refused unless they are plain (no spaces, quotes or shell characters).
- 96e894d: Publishing metadata: keywords, homepage, bugs, author, engines and
  `publishConfig` (public access, npm provenance) on every package; each
  tarball now ships its README and LICENSE. Source maps are no longer built
  or shipped (they pointed at sources that are not published).
