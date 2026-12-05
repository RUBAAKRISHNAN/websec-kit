# Phase 9 notes: fixes from the NodeGoat trial

Source: the NodeGoat trial's `kit-feedback.md` (17 items), run 2026-12-05 on NodeGoat `c5cb68a`.
Branch `phase-9` (local only, not pushed).

## Progress

- [x] 1 `csrf.bodyField` (opt-in) + tests + changeset
- [x] 2 `rateLimit.global.skip` (opt-in) + static-before-kit pattern test + changeset
- [x] 3 authLimiter: default stays `false` (your decision); tests pin it
- [x] 10 DEP0190 fixed (Windows regression test reproduced it first)
- [x] 11 NODE_ENV found in app.json / Procfile / real .env
- [x] 12 key-named secrets (cryptoKey...), file-path values ignored
- [x] 13 audit `passed` + `notChecked`
- [x] 17 sanitizer verdict: context issue, pinned by tests; README + threat model
- [x] 4-9, 14-16 docs (README recipes, guide, CLI README)
- [x] docs/results-nodegoat.md, linked from README
- [x] checks: `npm run check`, `test:attacks`, `verify:install`, `npm audit`, coverage
- [x] reviewer subagent (8 findings, all fixed, tests first), /security-review (no findings)

## Triage of the 17 items

| #   | Item                                   | Status                                                                                                                     |
| --- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| 1   | CSRF header-only                       | Fixed: `csrf.bodyField` (default off)                                                                                      |
| 2   | Global limit counts static files       | Fixed: `rateLimit.global.skip` (default none) + documented pattern                                                         |
| 3   | authLimiter counts successes           | Won't change default: `true` would never count failed logins that answer 200 (NodeGoat does). Opt-in documented and tested |
| 4   | Production mode needs HTTPS            | Docs (guide: localhost HTTPS)                                                                                              |
| 5   | `npx` in docs                          | Docs: removed everywhere                                                                                                   |
| 6   | `--save-dev` + `--omit=dev`            | Docs (tools folder)                                                                                                        |
| 7   | Express ^4.21 not stated               | Docs (README + guide)                                                                                                      |
| 8   | validate() needs zod                   | Docs                                                                                                                       |
| 9   | Runtime deps / argon2 script           | Docs                                                                                                                       |
| 10  | DEP0190                                | Fixed                                                                                                                      |
| 11  | False node-env-not-production          | Fixed                                                                                                                      |
| 12  | cryptoKey missed                       | Fixed                                                                                                                      |
| 13  | No passed/notChecked                   | Fixed                                                                                                                      |
| 14  | requireAuth recipe for express-session | Docs                                                                                                                       |
| 15  | Nonces don't cover style attributes    | Docs                                                                                                                       |
| 16  | X-Powered-By on assets before the kit  | Docs (static recipe)                                                                                                       |
| 17  | Sanitizer attribute payloads           | Verdict: no bypass (context issue). Tests + docs. Forbidding `<form>`: LATER                                               |

Won't fix: roles / RBAC (documented as a limit).

## Checks (2026-12-05)

- `npm run check`: build, lint, typecheck OK; tests 1290 passed, 1 skipped. One run timed out `readme.test.ts` under memory pressure; it passes alone (4.6 s) and in a full rerun.
- `npm run test:attacks`: 204 passed, 1 skipped. `verify:install`: 12 checks passed. `npm audit`: 0 vulnerabilities.
- Coverage: 97.28% statements, 94.1% branches.

## Process note

- One command accidentally ran `npx --version` (checked nothing, installed nothing). Against the rules; not repeated.

## Review results

- `/security-review` on `main..phase-9`: no high/medium findings (it first picked up the NodeGoat repo by cwd; re-scoped manually).
- Reviewer subagent, 8 findings, all fixed with tests: base64 secrets starting with "/" were treated as paths; "passed" was claimed after a truncated scan, for headers on http, and for cookies with no cookie; bodyField removed a same-named JSON field; .env.local/.test/.development counted as production and an inline comment didn't; docs wrongly said a repeated `_csrf` is refused (with default hpp the last value counts, it must still be valid); docs didn't warn that everything under a `skip` prefix is unlimited.
- Final: `npm run check` 1295 passed / 1 skipped; `test:attacks` 204 passed / 1 skipped; `verify:install` OK; `npm audit` 0.
