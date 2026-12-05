# @websec-kit/core

The configuration layer of [websec-kit](https://github.com/RUBAAKRISHNAN/websec-kit#readme):
the config schema (zod), the secure defaults, the merge rules and
`resolveConfig()`, which checks a config and its secrets at startup.

> Status: early development (0.x): the API may change before 1.0.

## Install

```sh
npm install @websec-kit/core
```

Most apps don't need this: `npm install websec-kit` installs it for you.

## In short

- **What it is:** the shared config code. Most people never install it
  directly: `websec-kit` depends on it and re-exports what you need.
- **Install:** `npm install @websec-kit/core` (only if you build your own
  integration).
- **Use:**

```js
import { resolveConfig } from "@websec-kit/core";

const config = resolveConfig({ rateLimit: { global: { limit: 200 } } }, { env: process.env });
console.log(config.rateLimit.global.limit); // 200
```

With `NODE_ENV` unset or `production`, the secrets (`SESSION_SECRET`,
`CSRF_SECRET`, `JWT_SECRET`) must be set; `development` and `test` relax
that. `resolveConfig()` throws a `WebsecConfigError` that lists every problem at
once (unknown keys, unsafe values, missing or short secrets in production).
The result is deep-frozen, and secrets print as `[REDACTED]`.

## What it exports

| Export                                     | What it is                                                             |
| ------------------------------------------ | ---------------------------------------------------------------------- |
| `resolveConfig(userConfig?, options?)`     | Merges your config over the defaults, validates it, reads the secrets. |
| `defaults`                                 | The default config (frozen).                                           |
| `websecConfigSchema`                       | The zod schema; unknown keys are errors.                               |
| `deepMerge(base, override)`                | Objects merge, arrays replace, `__proto__`/`constructor` are refused.  |
| `WebsecConfigError`, `formatPath`          | Thrown for an invalid config; `issues` lists `{ path, message }`.      |
| `deepFreeze`, `isPlainObject`              | Small helpers used by the merge and by websec-kit.                     |
| `WebsecUserConfig`, `ResolvedWebsecConfig` | TypeScript types for your config and the resolved one.                 |

Every option is described in the
[configuration reference](https://github.com/RUBAAKRISHNAN/websec-kit#configuration-reference).

## Requirements

Node.js `^22.22.2 || >=24.15.0`. ESM and CommonJS builds, full TypeScript
types.

## License

MIT
