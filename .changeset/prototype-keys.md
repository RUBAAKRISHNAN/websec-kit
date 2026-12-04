---
"@websec-kit/core": minor
"websec-kit": minor
---

Refuse prototype-pollution keys. Request bodies, query strings and
`guardParams()` values containing `__proto__` (at any depth, also inside
arrays) or a `constructor.prototype` path now get 400
`PROTOTYPE_KEY_BLOCKED`, logged with that reason. `guardBody()` checks
them too. New option `sanitize.prototypeKeys.enabled` (default `true`);
`guardBody({ prototypeKeys: false })` skips the check for one route.
