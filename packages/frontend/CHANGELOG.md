# @websec-kit/frontend

## 0.1.1

### Patch Changes

- 22d6504: READMEs: published on npm (status lines updated, npm badge); the CLI
  package is `@websec-kit/cli`, the command is still `websec`.

## 0.1.0

### Minor Changes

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

### Patch Changes

- 96e894d: Publishing metadata: keywords, homepage, bugs, author, engines and
  `publishConfig` (public access, npm provenance) on every package; each
  tarball now ships its README and LICENSE. Source maps are no longer built
  or shipped (they pointed at sources that are not published).
