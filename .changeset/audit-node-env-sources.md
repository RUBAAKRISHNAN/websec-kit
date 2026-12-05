---
"websec": patch
---

`websec audit` no longer reports "NODE_ENV=production is not set anywhere"
when it is set in a root `app.json` (`env.NODE_ENV`, plain or `{ value }`),
a `Procfile`, or a real `.env` / `.env.production` file. Templates such as
`.env.example` still don't count. Found by the NodeGoat trial (its
`app.json` sets production).
