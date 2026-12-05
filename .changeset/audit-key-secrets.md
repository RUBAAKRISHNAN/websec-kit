---
"websec": patch
---

`websec audit` now also flags hard-coded values under key-style names such
as `cryptoKey`, `encryptionKey`, `signing_key`, `SESSION_KEY`, `cookieKey`,
`hmacKey` and `masterKey` (NodeGoat's `cryptoKey` was missed). Values that
are file paths (`./keys/server.pem`, `/etc/app/crypto.key`) are not treated
as secrets.
