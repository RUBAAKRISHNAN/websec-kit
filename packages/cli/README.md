# websec (CLI)

`websec init` adds websec-kit to an Express project. `websec audit` checks a
codebase, and optionally a running server, and prints a score out of 100
with a fix for every finding.

> **Not published yet.** websec-kit and this CLI are not on npm. Until they
> are, anyone could register the names there, so `websec init` installs
> only the **exact** version that matches the CLI, and only after showing
> you the command.

All websec-kit packages share one version (they are released together),
so `websec --version` is also the websec-kit version `init` installs.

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
listed as such.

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
  formats, and secret-sounding names assigned a long string. The value is
  **never** printed, only the file and line.
- **Missing protections** in an Express app: security headers, rate
  limiting and CSRF. websec-kit covers all three.
- **Vulnerable dependencies:** `npm audit --json`, summarised by severity.
  It needs a `package-lock.json` and network access; otherwise it is listed
  as skipped.
- **`NODE_ENV`:** `NODE_ENV=production` set nowhere (start script,
  Dockerfile, `.env.example`), or code that forces development mode.
- **`eval`, `new Function` and string timers.**
- **SQL built from strings** (template literals with `${}`, or `+`
  concatenation).

**Live checks** (`--url`; GET requests only, all to the URL's origin):

- Security headers: CSP (missing or weak), HSTS on https, nosniff, frame
  protection, Referrer-Policy.
- Cookie flags: HttpOnly, SameSite, and Secure on https.
- CORS: `*`, or a made-up origin reflected (critical when credentials are
  allowed).
- `X-Powered-By` and a versioned `Server` header.
- The http version redirects to https (not checked on localhost).
- Error pages: badly encoded paths must not return stack traces or file
  paths.
- Rate limiting: up to 150 quick requests must hit a `429`. This runs last,
  so it doesn't affect the other checks.

**Score:** start at 100 and subtract critical 25, high 10, medium 5, low 2.
Each check counts once, at its worst severity, however many places it
fires, so 40 hardcoded secrets are one problem to fix. The score never goes
below 0.

**Exit codes:** `0` ok; `1` score below `--fail-under`; `2` usage error, a
folder that doesn't exist, or an unreachable `--url`.

**These are heuristics.** They catch common mistakes. A score of 100 is not
proof that an app is secure, and a finding can be a false positive (for
example a test fixture).

### In CI

```yaml
- run: npx websec audit --json --fail-under 80 > websec-audit.json
```
