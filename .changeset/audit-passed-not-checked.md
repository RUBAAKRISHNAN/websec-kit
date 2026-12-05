---
"websec": minor
---

`websec audit --json` now also lists `passed` (the checks that ran
completely and found nothing, e.g. `secrets`, `headers`, `rate-limit`) and
`notChecked` (risks the tool cannot see at all: password storage, session
fixation, access control and roles, open redirects, SSRF, business logic).
The terminal report shows both in one line each. In the NodeGoat trial the
score rose from 0 to 36 while every one of those was still open.
