---
"@websec-kit/core": minor
"websec-kit": minor
---

Removed `cookies.enabled`, `access.enabled` and `validation.enabled`. They were
accepted but never switched anything off. Passing one now fails at startup
with "was removed in 0.1.0"; delete the line from your config.
