# Contributing to websec-kit

Thanks for helping. A few ground rules keep a security library trustworthy.

## Principles

1. **No custom crypto.** Never write your own hashing, encryption or token
   logic. Wrap a well-maintained package instead.
2. **Secure by default.** A new option must default to the safer behaviour.
   Users loosen settings by explicit override only.
3. **Be honest.** Docs must not claim protections the code doesn't provide.
4. **Explain the why.** Comment security decisions, especially middleware order.

## Setup

Requires Node.js 22.13+ (the dev tools need it; the published packages support Node 22 and 24).

```sh
npm install
npm run check   # lint + typecheck + build + tests
```

Useful scripts:

| Command             | What it does                  |
| ------------------- | ----------------------------- |
| `npm run build`     | Build every package with tsup |
| `npm run typecheck` | Type-check the whole repo     |
| `npm run lint`      | ESLint (type-aware)           |
| `npm test`          | Run all tests with vitest     |
| `npm run format`    | Format with Prettier          |

## Pull requests

- Add tests for every behaviour change. Security fixes need a test that fails
  before the fix.
- Keep TypeScript strict: no `any`, no lint-rule disables without a comment
  explaining why.
- Keep dependencies minimal and pinned.
- One logical change per PR, with a clear description.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](./SECURITY.md).
