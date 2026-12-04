---
"websec-kit": minor
---

Responses that must not be cached now say so: every websec error response
(404, blocked requests, 413/415, 500) and every response that sets a cookie
through `secureCookie()` is sent with `Cache-Control: no-store`, so no
browser or shared cache keeps an error or replays a `Set-Cookie` to another
visitor. An app can still set its own `Cache-Control` after
`secureCookie()`. Found by the ZAP baseline scan (rule 10049).
