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
