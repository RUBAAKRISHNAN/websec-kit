---
"@websec-kit/core": minor
"websec-kit": minor
---

New opt-in `csrf.bodyField` (off by default): also read the CSRF token from
a named field of a form-encoded body, for server-rendered `<form method="post">`
pages, which cannot send the `x-csrf-token` header. The header still wins;
JSON and multipart bodies are never read; a repeated field counts by its
last value (default hpp guard), which must still be a valid token; the field
is removed from form bodies after a successful check. Found by the
NodeGoat trial (every form answered 403).
