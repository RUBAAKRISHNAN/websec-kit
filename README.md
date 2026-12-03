# websec-kit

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

## Development

Requires Node.js 22 or newer. CI runs on Node 22 and 24.

```sh
npm install
npm run check
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).

## License

MIT
