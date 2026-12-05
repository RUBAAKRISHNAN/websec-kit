---
"@websec-kit/core": minor
"websec-kit": minor
---

New opt-in `rateLimit.global.skip` (no default): a function `(req) => boolean`;
requests it returns exactly `true` for are not counted by the global limiter
(for example static assets), and still get every other protection. A
throwing function counts the request. The auth limiter has no skip. The
README also documents serving static files before `websec()`. Found by the
NodeGoat trial (429 after about eight page views, because each page loads
8 to 13 assets).
