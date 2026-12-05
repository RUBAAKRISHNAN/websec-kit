# Results: websec-kit on OWASP NodeGoat

[OWASP NodeGoat](https://github.com/OWASP/NodeGoat) is a deliberately
vulnerable Node.js/Express app for learning the OWASP Top 10 (Apache 2.0;
none of its code is in this repository). We added websec-kit to it to see
what the kit really stops in an app it was not written for.

- **Tested:** NodeGoat commit `c5cb68a`, on 2026-12-05, Node.js 24.22.3,
  MongoDB 4.4 in Docker, localhost only.
- **Kit:** websec-kit 0.0.0 from local tarballs, before the phase 9 fixes
  (`csrf.bodyField` and `rateLimit.global.skip` did not exist yet; the app
  needed workarounds, listed below).
- **Proof:** a localhost attack script run before and after, one test per
  row. The trial's notes and JSON results stay in the NodeGoat working copy
  (`docs/websec-trial/`), not here.

## What the kit stops

| NodeGoat category                     | Verdict                   | Before → after (localhost)                                                                                                                                                                                                                  |
| ------------------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Injection                             | Stops partly              | `{"$gt": ""}` login keys reached the handler → 400 by default. Server-side `eval` (`PWNED-42` came back) and a MongoDB `$where` injection (3 → 18 rows) → 400 only because we wrote digit-only `validate()` schemas; the code is unchanged. |
| Broken authentication and sessions    | Stops partly              | Password guessing: 8 × 200 → 429. Session cookie `HttpOnly` only → `HttpOnly; Secure; SameSite=Lax`, 2 h. Not stopped: session fixation (same id before and after login), plaintext passwords.                                              |
| Cross-site scripting                  | Stops partly              | Stored `<script>` in a profile name: rendered raw → removed by the sanitizer, inline script blocked by CSP. Attribute-breakout text passes the sanitizer; only CSP stops it (see the threat model). Templates still don't escape.           |
| Insecure direct object reference      | Stops where you add it    | Another user's `/allocations/:id`: 200 with their data → 403 with `requireOwner()`. Routes without it stay open.                                                                                                                            |
| Security misconfiguration             | Stops                     | Missing `nosniff`, `X-Frame-Options`, CSP, `Referrer-Policy`, plus `X-Powered-By: Express` → all set, header removed; errors answer generic JSON.                                                                                           |
| Sensitive data exposure               | Stops partly              | HSTS and `Secure` cookies on HTTPS; startup refuses missing or short secrets. Not stopped: the profile page (SSN, bank details) is cacheable, data and passwords are stored in plaintext.                                                   |
| Missing function-level access control | Does not stop             | A normal user opens the admin-only `/benefits`: 200 → 200. The kit has no roles.                                                                                                                                                            |
| Cross-site request forgery            | Stops                     | Cross-site `POST /profile` without a token: 200 and the profile changed → 403 `CSRF_INVALID`.                                                                                                                                               |
| Components with known vulnerabilities | Does not stop (reports)   | `websec audit` lists 152 dependency advisories before and after. An old `marked` still renders a `javascript:` link; CSP blocks it from running.                                                                                            |
| Unvalidated redirects                 | Stops partly (you add it) | `/learn?url=https://evil.example`: 302 to the attacker → 400, only with an allowlist we wrote in `validate()`. There is no redirect helper.                                                                                                 |

## The audit score, and why it stayed low

`websec audit` (static plus live): **0/100 before, 36/100 after.** The score
counts checks; it is not a security rating. The remaining findings are in
the app itself, which the kit cannot change: 152 advisories in old
dependencies (39 critical, 61 high, 46 moderate, 6 low), hard-coded secrets
in its config files, and `eval` of request input. The audit also cannot
see plaintext passwords, session fixation, missing role checks or open
redirects; its JSON output now says so (`notChecked`).

## What the kit forced the app to change

- **HTTPS.** In production mode the session cookie is `Secure`, and
  express-session does not send it over plain HTTP, so login failed. We
  served HTTPS on 127.0.0.1 with a self-signed certificate instead of
  weakening the cookie.
- **CSRF token in a form field.** Plain HTML forms can't send the header;
  every form answered 403. The trial used a small middleware copying a
  `_csrf` field into the header; the kit now has `csrf.bodyField`.
- **CSP nonces.** One inline login script got a nonce; 27 inline `style`
  attributes and 2 `<style>` blocks moved to CSS files. No `unsafe-inline`.
- **Static files.** Each page loads 8 to 13 assets, and the global limit
  (100 per 15 minutes) counted them: 429 after about eight page views. The
  trial served static files before the kit; the kit now has
  `rateLimit.global.skip`.
- **Express upgrade.** 4.16.4 → 4.22.3, because the kit needs `^4.21.0`.

Not changed by us (out of scope, listed in the trial notes): plaintext
passwords, session fixation, the admin check on `/benefits`, server-side
request forgery, a ReDoS-prone regex, `eval`, and template autoescaping.

## Reproduce it

1. Clone NodeGoat at `c5cb68a`; run MongoDB 4.4 bound to `127.0.0.1` only.
2. Install its production dependencies, upgrade Express to `^4.21`, bind the
   server to `127.0.0.1`, and record a baseline with
   `node node_modules/@websec-kit/cli/dist/index.js audit --url http://127.0.0.1:4000 --json`.
3. Add websec-kit as in [use-in-your-own-project.md](./use-in-your-own-project.md),
   with the [server-rendered forms](../README.md#server-rendered-html-forms)
   and [static files](../README.md#static-files-and-the-global-limit)
   recipes, `authLimiter()` on login and signup, `validate()` on routes that
   take input, and `requireOwner()` on `/allocations/:userId`.
4. Run it in production mode over local HTTPS, re-run the audit, and repeat
   each attack in the table against `https://127.0.0.1:4000`.

NodeGoat is vulnerable on purpose: never expose it to a network.
