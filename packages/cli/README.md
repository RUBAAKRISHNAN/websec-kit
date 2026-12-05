# @websec-kit/cli (the `websec` command)

`websec init` adds websec-kit to an Express project. `websec audit` checks a
codebase, and optionally a running server, and prints a score out of 100
with a fix for every finding.

> Published on npm as `@websec-kit/cli` (the name `websec` was refused as
> too similar to an existing package). The command is still `websec`.
> `websec init` installs only the **exact** websec-kit version that
> matches the CLI, and only after showing you the command.

## Install

```sh
npm install --save-dev @websec-kit/cli
npm exec websec init     # set up websec-kit in this project
npm exec websec audit    # score this project
```

All websec-kit packages share one version (they are released together),
so `websec --version` is also the websec-kit version `init` installs.

## In short

- **What it is:** a command-line tool: `websec init` sets up websec-kit in
  an Express project, `websec audit` checks a codebase or a running site.
- **Install:** `npm install --save-dev @websec-kit/cli` (or run it once with your
  package manager's runner).
- **Use:**

```sh
websec init
websec audit
websec audit --url http://localhost:3000
```

Without a package runner: add `"audit": "websec audit"` to your
`package.json` scripts and run `npm run audit`, or call
`node node_modules/@websec-kit/cli/dist/index.js audit` directly.

Full documentation: the [project README](https://github.com/RUBAAKRISHNAN/websec-kit#readme).

## `websec init`

```sh
websec init            # asks before installing or changing anything
websec init --yes      # installs without asking; still never changes existing files
websec init --no-install --dir ./my-app
```

It:

1. Detects the project: Express, TypeScript or JavaScript, ES modules or
   CommonJS, the package manager (from the lockfile) and the app's entry
   file.
2. Installs `websec-kit@<version>` with your package manager, after a yes.
3. Creates `security.config.js` (`.ts` for TypeScript projects): every
   option with its secure default and a comment saying why. Secrets are
   never written there.
4. Creates `.env.example` with the required secrets and a command to
   generate them, and makes sure `.gitignore` ignores `.env`.
5. Prints the lines that wire websec into the app and, after a yes, adds
   them to the entry file. The import goes at the top, and `app.use(...)`
   goes right after `const app = express()`. If it can't find exactly one
   such line, it only prints them.

It never overwrites or edits an existing file without asking, and `--yes`
never answers that question: with `--yes`, existing files are kept and
listed as such. It never writes through a symlink, and only edits an entry
file that is a regular file inside the project.

In a CommonJS entry file of an ES-module (or TypeScript) project, the
config is loaded with `require("./security.config.js").default`.

## `websec audit`

```sh
websec audit                                   # scan the current folder
websec audit --dir ./my-app --url http://localhost:3000
websec audit --json --fail-under 80            # for CI
```

| Option                 | Meaning                                                            |
| ---------------------- | ------------------------------------------------------------------ |
| `--dir <path>`         | Project folder to scan (default: current folder).                  |
| `--url <url>`          | Also check a running server. **Only use it on servers you own.**   |
| `--json`               | Print machine-readable JSON only.                                  |
| `--fail-under <0-100>` | Exit with code 1 when the score is below this. Without it, exit 0. |
| `--no-burst`           | Skip the rate-limit check (it sends up to 150 GET requests).       |

**Static checks** (`node_modules`, build output, symlinks and files over
1 MB are skipped):

- **`.env` files:** committed to git (critical) or not ignored (high).
  `.env.example` is fine.
- **Hardcoded secrets:** private keys, AWS, Stripe, GitHub and Slack key
  formats (also in Dockerfiles and `.env.example`-style templates),
  secret-sounding names assigned a long string, and fallbacks like
  `process.env.JWT_SECRET || "..."`. The value is **never** printed, only
  the file and line.
- **Missing protections** in an Express app: security headers, rate
  limiting and CSRF. A package counts only when the code imports it
  (being in `package.json` is not enough); websec-kit covers all three
  once `websec(...)` or `websec.protect(...)` is called.
- **Vulnerable dependencies:** `npm audit --json`, summarised by severity.
  It needs a `package-lock.json` and network access; otherwise it is listed
  as skipped.
- **`NODE_ENV`:** `NODE_ENV=production` set nowhere (start script,
  Dockerfile, docker-compose, PM2 ecosystem file; a `.env.example` doesn't
  count), or code that forces development mode.
- **`eval`, `new Function`, string timers and `node:vm`** (`vm` is not a
  sandbox).
- **SQL built from strings** (template literals with `${}`, also over
  several lines, or `+` concatenation).

`audit` runs `git` and `npm` from your `PATH`, never from the scanned
folder (a project could ship its own `git.exe` or `npm.cmd`), and turns
off the repository's `core.fsmonitor` setting, which could otherwise run a
program.

**Live checks** (`--url`; GET requests only, all to the URL's origin):

- Security headers: CSP (missing, weak, or not restricting scripts at
  all), HSTS of at least 180 days on https, nosniff, frame protection,
  Referrer-Policy. Redirects on the same origin (e.g. `/` to `/login`) are
  followed, up to 5.
- Cookie flags: HttpOnly, SameSite, and Secure on https.
- CORS: `*`, or a made-up origin reflected (critical when credentials are
  allowed).
- `X-Powered-By` and a versioned `Server` header.
- The http version redirects to https (not checked on localhost).
- Error pages: badly encoded paths must not return stack traces or file
  paths.
- Rate limiting: up to 150 quick requests must hit a `429`. This runs last,
  so it doesn't affect the other checks. If requests start failing
  part-way, the check is listed as skipped (the result is unknown).

**Score:** start at 100 and subtract critical 25, high 10, medium 5, low 2.
Each check counts once, at its worst severity, however many places it
fires, so 40 hardcoded secrets are one problem to fix. The score never goes
below 0.

**Exit codes:** `0` ok; `1` score below `--fail-under`; `2` usage error, a
folder that doesn't exist, or an unreachable `--url`. On exit code `2` the
error goes to stderr and, even with `--json`, nothing is printed on
stdout. `--url` may not contain a user name or password.

**These are heuristics.** They catch common mistakes. A score of 100 is not
proof that an app is secure, and a finding can be a false positive (for
example a test fixture).

### In CI

```yaml
- run: node node_modules/@websec-kit/cli/dist/index.js audit --json --fail-under 80 > websec-audit.json
```
