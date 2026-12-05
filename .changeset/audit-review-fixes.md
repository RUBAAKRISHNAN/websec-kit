---
"websec": patch
---

`websec audit` reports `passed` more carefully: no static check is listed as
passed when the scan stopped at 5000 files, `headers` is not passed on plain
http (HSTS unchecked), and `cookies` is not passed when the page set no
cookie. NODE_ENV detection now reads only `.env` and `.env.production`
(not `.env.local`, `.env.development`, `.env.test`) and accepts an inline
`# comment`. Key-file paths are recognised only with a key-file extension,
so a base64 secret starting with `/` is still flagged.
