## What and why

<!-- What does this change, and why is it needed? Link the issue if there is one. -->

## Security checklist

- [ ] No secrets, tokens, real credentials or personal data in the code, tests or commit history.
- [ ] New input is validated, and any SQL uses parameters.
- [ ] No weaker defaults (headers, cookies, CSRF, rate limits, CORS) without a documented reason.
- [ ] New or updated dependencies are pinned exactly, needed, and come from a trusted publisher.
- [ ] Workflow changes keep: least-privilege `permissions`, SHA-pinned actions, no user-controlled `${{ }}` in `run:`, `persist-credentials: false`.
- [ ] Tests cover the change (an attack test, if it touches a protection).
- [ ] A changeset is added if a published package changes (`npm run changeset`).

> Found a vulnerability? Do not describe it here. Use private vulnerability
> reporting instead (see [SECURITY.md](../SECURITY.md)).
