# Push notes (first push to GitHub)

Repository: https://github.com/RUBAAKRISHNAN/websec-kit (created empty by the
maintainer). Prepared 2026-12-04. Nothing on GitHub or npm was changed by
the preparation; the push itself needs the maintainer's explicit "yes".

## 1. Node

`node -v` = v24.22.3, inside the packages' engines range
`^22.22.2 || >=24.15.0`, and the same major version as CI and Release.

## 2. Results and gates (on Node 24.22.3)

- `npm run demo:results`: vulnerable-app 24/100, protected-app 93/100
  (unchanged; only the Node version and one source line number moved).
- `npm run check`: 1214 passed, 1 skipped. `npm run test:attacks`: 195
  passed. `npm run verify:install`: 12/12. `npm audit`: 0.

## 3. Placeholders

Every `OWNER/REPO` became `RUBAAKRISHNAN/websec-kit` and `@OWNER` in
CODEOWNERS became `@RUBAAKRISHNAN` (package.json repository/bugs/homepage,
package READMEs, README badge, issue template, `tests/packages.test.ts`,
own-project guide, docs). The frontend README's link to the express README
is now absolute (relative links break on npmjs.com).
`scripts/check-release.mjs` still refuses the old placeholder.

## 4. Public-readiness scan (whole history)

| Check                                                              | Result                                                                                                                                                                                              |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Secrets (gitleaks 8.30.1, pinned digest, `git` mode)               | 40 commits, ~1.27 MB: **no leaks**. Run offline (`--network none`), repo mounted read-only, the repo's `.gitleaks.toml`.                                                                            |
| Absolute paths, home folder, OS user name (from the env)           | 698 blobs in all history: **none**. Commit messages: none.                                                                                                                                          |
| Drive-letter paths                                                 | One: `D:/projects` in a comment in `tests/packages.test.ts` explaining what the check looks for (an example, not a real path).                                                                      |
| `.env*`, `node_modules`, `dist`, `.tgz`, coverage, logs, databases | **None ever committed.**                                                                                                                                                                            |
| Files over 500 kB, binaries                                        | **None.**                                                                                                                                                                                           |
| Vulnerable demo                                                    | Banner in its README and first line of `src/app.js` ("INTENTIONALLY INSECURE ... NEVER DEPLOY"), prints a warning on start, `"private": true`. Attack payloads in `tests/attacks/` are intentional. |

**Email addresses in history:** before the push, all commits used the
maintainer's personal Gmail address as author and committer. At the
maintainer's request every commit was rewritten (backup branch
`backup/before-email-rewrite`, kept locally) to the GitHub no-reply
address `223004662+RUBAAKRISHNAN@users.noreply.github.com`, which is also
set as this repository's `user.email` for future commits.

## 5. Claims check

- npm badge removed until the first release: it pointed at a package name
  nobody owns yet (if someone else registered it, the README would show
  their package). Re-adding it is in the release checklist.
- "Not published to npm yet" is now in every package README (frontend had
  none).
- The CI badge points at this repository; it shows "no status" until the
  first run.
- SECURITY.md sends reports to GitHub private vulnerability reporting,
  which works only after the maintainer enables it (manual step).
- LICENSE: MIT, "websec-kit contributors". No claim of being unbreakable.

## 6. Push

After the maintainer's "yes": `origin` =
https://github.com/RUBAAKRISHNAN/websec-kit.git, `git push -u origin main`,
41 commits up to `0b01873`. No tags, no force. Backup branches stay local.

## 7. First CI run (read through the public GitHub API, read-only)

| Workflow / job                          | Result  |
| --------------------------------------- | ------- |
| CI / Node 22                            | failure |
| CI / Node 24                            | failure |
| Security / CodeQL (security-extended)   | success |
| Security / gitleaks (full history)      | success |
| Security / Semgrep                      | success |
| Security / Dependency audit, signatures | success |
| Security / ZAP baseline (vulnerable)    | success |
| Security / ZAP baseline (protected)     | failure |

- **CI (both Node versions):** `tests/packages.test.ts` reported
  "OS user name" in the `websec` README. On GitHub Actions the OS user is
  `runner`, and the CLI README uses the word "runner". False positive;
  fixed locally in `12f145d` (generic CI accounts are skipped; the
  home-folder and repo-path checks still run). Not pushed yet.
- **ZAP (protected app):** zap-baseline exited 2 (= at least one WARN
  alert). Which alert can't be read without signing in (job logs and
  artifacts need authentication). Needs the job log or the `zap-protected`
  artifact.
- Expected problems that did not occur: lockfile Linux optional packages,
  `node:sqlite` on Node 24, pinned digests/SHAs, gitleaks licence, Semgrep
  config, CodeQL (the repository is public, so it ran).

### Second run (`f93a79b`, after the runner fix)

CI: Node 22 and Node 24 **success**. Security: every job **success**
except ZAP baseline (protected app), still exit 2 (a WARN alert); the
alert name is in the job log, which needs a signed-in account to read.

## 8. ZAP baseline (protected app): made green

**Reproduced locally** with the workflow's pinned image
(`ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1…9437c`), the same rules file and
options (`-c rules.tsv -m 2`), against the protected app in strict mode on
127.0.0.1. Docker Desktop on Windows can't reach the host's loopback with
`--network host`, so locally ZAP addressed it as
`http://host.docker.internal:3002` (Docker forwards that to the app on
127.0.0.1; the app's address and the CI target are unchanged). Local result
before the fix: exit 2, matching CI:

```text
WARN-NEW: Storable and Cacheable Content [10049] x 3   (/, /robots.txt, /sitemap.xml)
WARN-NEW: Session Management Response Identified [10112] x 1   (cookie __Host-sid)
FAIL-NEW: 0  WARN-NEW: 2  INFO: 0  IGNORE: 0  PASS: 66
```

**10049, fixed (real gap), tests first:**

- `/` is the page that sets each visitor's session cookie, and
  `express.static` sent it as `public, max-age=0`: a shared cache could
  store the response together with its `Set-Cookie`. The `/robots.txt` and
  `/sitemap.xml` hits were websec 404 errors without any cache directive.
- Kit (`websec-kit`, changeset minor): `sendError()` (every websec error
  response) and `secureCookie()` now send `Cache-Control: no-store`; an app
  can still set its own policy after `secureCookie()`. Ordinary responses
  are untouched. Tests: `packages/express/test/cacheControl.test.ts`.
- Demo: the protected app's static page is served with `no-store`. Test:
  `tests/protected-app.test.ts` ("caching").
- After the fix ZAP reports the same three URLs as **Non-Storable Content**,
  still under rule 10049 (the rule reports the cache status of every
  response, whatever it is).

**Accepted, as INFO (still shown in the report, never fail the job):**

- `10049`: after the fix it reports exactly the wanted state
  (Non-Storable, `no-store`). A regression to cacheable is caught by the
  tests above, not by this rule.
- `10112`: ZAP recognising `__Host-sid` as the session cookie (to configure
  its own session handling). Detection, not a weakness; the cookie's flags
  are checked by rules that stay on and pass (10010 HttpOnly, 10011 Secure,
  10054 SameSite).

**Removed:** the old `90004` (Spectre site isolation) IGNORE entry. It was a
prediction and never fired (IGNORE: 0), so it only risked hiding a future
alert. Nothing else is ignored; the threshold (`-m 2`, any WARN fails), the
target and the rule set are unchanged.

**Local result after the fix:** exit 0.

```text
INFO: Non-Storable Content [10049] x 3
INFO: Session Management Response Identified [10112] x 3
FAIL-NEW: 0  WARN-NEW: 0  INFO: 2  IGNORE: 0  PASS: 66
```

**Workflow:** the ZAP step now writes its exit code and alert lines to the
job summary (`$GITHUB_STEP_SUMMARY`) and uploads the raw output
(`zap-output.txt`) with the reports. It takes ZAP's exit code through
`PIPESTATUS`, so `tee` can't hide a failure.

**Gates:** `npm run check` 1228 passed (1 skipped), `npm run test:attacks`
200 passed, `npm audit` 0. `demo:results`: unchanged scores (24/100 and
93/100); one source line number moved.

### Third run (`92806cd`)

CI: Node 22 and Node 24 **success**. Security: every job **success**,
including ZAP baseline (protected app). First all-green run.
