# websec-kit

<!-- Replace OWNER/REPO with your GitHub user and repository name. -->

[![CI](https://github.com/OWNER/REPO/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/ci.yml)

Strong-default security middleware for Node.js/Express: one call, one config,
proven packages underneath.

> **Status:** early development. Not published yet.

websec-kit does not invent cryptography or security logic. It combines
well-known packages (`helmet`, `cors`, `express-rate-limit`, `csrf-csrf`,
`argon2`, `jose`, `zod`, `pino` and others) in the right order, with safe
defaults. It protects against the most common web attacks by default; it does
not make an application "unhackable".

## Repository layout

| Path                      | Contents                                                 |
| ------------------------- | -------------------------------------------------------- |
| `packages/core`           | Config schema, defaults, merge logic, shared types       |
| `packages/express`        | The `websec()` middleware (published as `websec-kit`)    |
| `packages/frontend`       | Browser sanitizer, CSRF-aware fetch, safe links          |
| `packages/cli`            | `websec init` and `websec audit` (published as `websec`) |
| `examples/vulnerable-app` | Deliberately insecure demo (never deploy)                |
| `examples/protected-app`  | Same app protected by websec-kit                         |
| `tests/`                  | Attack-simulation tests                                  |
| `docs/`                   | Architecture, threat model, notes                        |

## Strict mode and NODE_ENV

websec-kit fails closed. Production ("strict") rules apply unless `NODE_ENV`
is exactly `development` or `test` (spaces and letter case are ignored). An
unset or unknown value such as `staging` or `dev` is treated as production:
cookies must be secure and `SESSION_SECRET`, `CSRF_SECRET` and `JWT_SECRET`
must be set, each at least 32 characters. For local work, run with
`NODE_ENV=development`.

## Try it yourself

After `npm ci` and `npm run build`, in three terminals:

```sh
npm start --workspace vulnerable-app     # http://127.0.0.1:3001, INTENTIONALLY INSECURE (loopback only)
npm run demo --workspace protected-app   # http://127.0.0.1:3002, the same routes with websec-kit
npm run test:attacks                     # every attack: exploits the first, fails on the second
```

The attack tests start their own copies of both apps, so the third command
also works on its own. `npm run demo:results` runs `websec audit` against
both apps and writes the before/after scores to
[docs/results.md](./docs/results.md).
[tests/attacks/limits.test.ts](./tests/attacks/limits.test.ts) shows what
the kit does **not** do for you: you still need parameterized queries and
ownership checks.

## Development

Requires Node.js 22 or newer: `websec-kit` itself declares `^22.22.2 || >=24.15.0`,
and the demo apps need `node:sqlite` (unflagged from 22.13.0; it prints an
`ExperimentalWarning`). CI runs on the newest Node 22 and Node 24
([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)); security scans are
described in [docs/ci-security.md](./docs/ci-security.md), and releases in
[docs/releasing.md](./docs/releasing.md).

```sh
npm install
npm run check          # build, lint, typecheck, package tests, workflow-rule tests
npm run test:attacks   # attack simulations against the demo apps (kept separate: about 30 s)
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).

## License

MIT
