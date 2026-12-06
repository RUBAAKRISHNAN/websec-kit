# CI and security automation

Everything here runs on GitHub Actions after the repository is pushed. Each
workflow has read-only permissions by default (`contents: read`), checks out
the code without keeping the token (`persist-credentials: false`), pins every
action to a full commit SHA and every container image to a digest, runs on a
pinned GitHub-hosted Ubuntu image, and has a time limit. No workflow takes a
URL or other free text as input, and none runs on `pull_request_target`.

`tests/workflows.test.ts` (part of `npm run check`) reads the workflow files
and fails if one of them:

- has top-level permissions other than exactly `contents: read`, or no
  concurrency group (pull request runs must cancel outdated ones; a release
  must never be cancelled);
- uses `pull_request_target`, a `schedule` outside `security.yml` and `scorecard.yml`, or a
  manual (`workflow_dispatch`) input that is not a boolean;
- has a `uses:` that is not a 40-character SHA followed by a `# vX` comment,
  or a local `./` action;
- has an image that is not pinned by digest in a `*_IMAGE` variable, a
  `container:` or a `services:` entry;
- has a `${{ }}` expression inside `run:`, an action's `script:`,
  `working-directory:` or `shell:`, or reads the `secrets` context at all;
- has a job without `timeout-minutes` or not on `ubuntu-XX.YY`;
- has a checkout that keeps credentials (unless a `# needs credentials:`
  comment just above it says why);
- gives `id-token: write` to any job other than the npm publish job and the
  job that runs `ossf/scorecard-action` in `scorecard.yml`; that Scorecard
  job must also keep to the Scorecard API's publishing rules (no `env`,
  `defaults`, `container` or `services`, no top-level `env` or `defaults`,
  and only the approved actions);
- can publish (npm, pnpm, yarn or changeset publish without `--dry-run`, or
  a publishing action) outside the `npm-publish` environment; in
  `release.yml`, the publishing job must also run only on a `v*` tag and
  must not check out or install code, and manual runs must default to a dry
  run.

It checks what the files say, not what GitHub does with them. An image
written directly into a script (rather than through a `*_IMAGE` variable) is
not checked, nor whether a SHA really belongs to the tag in its comment:
each was looked up in the action's own repository when it was pinned, and
Dependabot updates SHA and comment together.

These checks reduce risk; they do not prove the project is secure.

## `ci.yml`: build and test

| Job                  | What it does                                                                                                                                                                                                    |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Node 22`, `Node 24` | `npm ci`, `npm run check` (build, lint, typecheck, unit and workflow tests), then `npm run test:attacks` as its own step. On Node 24 it also uploads the coverage totals and an informational `npm audit` JSON. |

- **Catches:** build, type and lint errors; failing unit tests; coverage
  below 90% in a library package; an attack test where the protected app
  stops resisting; workflow files that break the rules above.
- **Cannot catch:** anything the tests don't exercise.
- **Reading a failure:** open the failed step; vitest prints the failing test
  and the assertion. Coverage failures name the package and the metric.

## `security.yml`: security checks

Runs on pull requests, pushes to `main`, by hand, and every Monday (new
advisories and rules appear even when the code doesn't change). Each check is
its own job, so one failure never hides another.

### `audit`: dependency audit and signatures

- `npm audit --audit-level=high` fails on any **high or critical** advisory in
  the installed dependency tree (low and moderate are reported, not fatal).
- `npm audit signatures` checks that every installed package's **registry
  signature** (and its **provenance attestation**, where the package has one)
  matches npm's public keys.
- **Catches:** known vulnerable versions; a tampered tarball or registry mirror.
- **Cannot catch:** a malicious package its real author published, unknown
  (0-day) vulnerabilities, or vulnerabilities in our own code.
- **Reading a failure:** the log lists each advisory with the package, the
  path to it and the fixed version. Update the dependency (Dependabot usually
  opens the pull request), or, if no fix exists, decide whether the
  vulnerable code is reachable and record the decision.

### `secrets`: gitleaks (full history)

- Uses the official gitleaks **release binary**, checked against the SHA-256
  published with the release, not `gitleaks-action` (that action needs a
  license key for organization accounts and posts PR comments with a token).
- First a **self-test**: a random, fake GitHub-token-shaped value is planted
  in a temp folder outside the repository and the scan must fail on it. Then
  it scans **every commit**.
- `.gitleaks.toml` extends the built-in rules and allowlists **nothing** (a
  full-history scan found no false positives; the demo passwords don't look
  like secrets to it).
- **Catches:** API keys, tokens and private keys in any commit, even ones
  later deleted.
- **Cannot catch:** secrets that don't match a known pattern (plain
  passwords), or secrets that were never committed.
- **Reading a failure:** the log shows the rule, file, line and commit (the
  secret itself is redacted). A real secret must be **revoked and rotated**
  first: deleting it from git does not make it safe. Then remove it from the
  code (and, if needed, from history).

### `semgrep`: static analysis

- Community rule sets `p/owasp-top-ten`, `p/javascript`, `p/typescript` and
  `p/nodejs`, from the official `semgrep/semgrep` image pinned by digest. No
  Semgrep account or token; metrics off; the code is mounted read-only.
- `.semgrepignore` excludes only `examples/vulnerable-app/` (deliberately
  insecure). Tests are scanned too. Two lines carry an inline
  `nosemgrep: <rule id>` comment with the reason (an HTML encoder Semgrep
  doesn't recognise; a deliberately insecure test fixture).
- **Catches:** common injection, XSS and misconfiguration patterns.
- **Cannot catch:** logic bugs, missing ownership checks, anything outside its
  patterns.
- **Reading a failure:** each finding names the rule, file and line with an
  explanation. Fix the code; suppress only a confirmed false positive, inline,
  with the rule id and a reason.

### `codeql`: semantic analysis

- `github/codeql-action` for JavaScript and TypeScript with the
  `security-extended` queries. This is the only job with a write permission
  (`security-events: write`), to upload results.
- `.github/codeql/codeql-config.yml` ignores `examples/vulnerable-app` and
  build output.
- **Free only for public repositories** (or private ones with GitHub Advanced
  Security). Results appear in the repository's **Security** tab, under
  **Code scanning**, not in the job log.
- **Catches:** data flowing from user input to dangerous sinks across files.
- **Cannot catch:** what it has no model for (custom sanitizers may cause false
  positives; business logic).

### `zap-protected` and `zap-vulnerable`: OWASP ZAP baseline

- The official ZAP image (`ghcr.io/zaproxy/zaproxy`, pinned by digest) runs
  `zap-baseline.py`: a short spider plus **passive** checks only (headers,
  cookies, information leaks). It does not attack.
- The app is started **inside the job on 127.0.0.1**, the protected one in
  strict mode with throwaway secrets generated in the job. No workflow scans
  anything else.
- **Threshold:** any WARN or FAIL alert not accepted in `.zap/rules.tsv` fails
  `zap-protected`. INFO alerts never fail. Each accepted alert has a reason.
- `zap-vulnerable` is **evidence only** (`continue-on-error`): it shows what
  the same scan finds without websec-kit.
- HTML and JSON reports and the raw scan output are uploaded as artifacts
  (14 days); the alert summary is also written to the job summary.
- **Catches:** missing or weak security headers, insecure cookies, leaking
  errors and versions.
- **Cannot catch:** injection, access control, anything needing a login (the
  baseline scan is passive and unauthenticated).
- **Reading a failure:** the job summary (and the log) lists each alert as
  `WARN-NEW` with its rule id; the HTML artifact has the details. Fix the header or cookie, or, if the
  alert is accepted on purpose, add it to `.zap/rules.tsv` with a reason.

## `scorecard.yml`: OpenSSF Scorecard

Runs [OpenSSF Scorecard](https://scorecard.dev) on every push to `main`,
weekly (Sunday 14:15 UTC) and whenever a branch protection rule changes. It
grades the repository's supply-chain practices (pinned dependencies, token
permissions, SAST, dependency updates, branch protection, code review and
more), uploads the findings to the Security tab, and publishes the result,
signed with a short-lived OIDC token, to api.scorecard.dev. That published
result is what the README badge and the
[viewer](https://scorecard.dev/viewer/?uri=github.com/RUBAAKRISHNAN/websec-kit)
show.

- **Permissions:** `security-events: write` (Security tab) and
  `id-token: write` (signing the published result), on this job only.
- **Restrictions:** the Scorecard API rejects results from a workflow that
  sets top-level `env`/`defaults`, has workflow-level write permissions, or
  whose job uses `env`, `defaults`, containers, services or actions outside
  its allowed list; `fail_on_publish_error: true` makes such a rejection
  fail the run, and `tests/workflows.test.ts` checks the same rules first.
- **Score depends on settings too:** Branch-Protection and Code-Review read
  the repository's settings and history, not files (see step 6 below).

## First push checklist

1. Create the repository on GitHub and push `main`.
2. The repository is `RUBAAKRISHNAN/websec-kit`: the CI badge in
   `README.md`, `.github/CODEOWNERS`, `.github/ISSUE_TEMPLATE/config.yml`
   and the `repository.url` of the four `packages/*/package.json` files
   point there (npm provenance requires the URL to match the repository
   exactly, including case; the release check still refuses the old
   `OWNER/REPO` placeholder, so a fork that forgets to change it fails).
3. Settings → Code security: turn on **Dependabot alerts**, **Dependabot
   security updates**, **Private vulnerability reporting** and, for a public
   repository, **Secret scanning** and **Push protection**.
4. Make the repository public if you want CodeQL for free (otherwise CodeQL
   needs GitHub Advanced Security, or remove the `codeql` job).
5. Open the **Actions** tab and check the first runs of **CI** and
   **Security**. For `zap-protected`, download the report: if it raises an
   alert that is acceptable, add it to `.zap/rules.tsv` with a reason.
   (Done for the first run on 2026-12-04: see `docs/push-notes.md`.)
6. Settings → Branches: protect `main` (require a pull request; require the
   status checks `Node 22`, `Node 24`, `Dependency audit and signatures`,
   `Secret scan (gitleaks, full history)`,
   `Semgrep (OWASP Top 10, JS, TS, Node.js)`, `CodeQL (security-extended)`
   and `ZAP baseline (protected app)`; require review from code owners;
   block force pushes).
7. Settings → Rules → Rulesets: add a **tag ruleset** for `v*` that only you
   can bypass (restrict creation, updates and deletion), so nobody else can
   push or move a release tag.
8. For releases, follow "One-time setup" in `docs/releasing.md`. Create the
   `npm-publish` environment **before** the first tag: if a workflow names an
   environment that doesn't exist, GitHub creates it on the fly with no
   protection rules, and the publish job would run without approval.

Workflow syntax and behaviour can only be fully verified by real runs on
GitHub; locally, `tests/workflows.test.ts` checks the rules, and gitleaks and
Semgrep were run with the same pinned images and configs.
