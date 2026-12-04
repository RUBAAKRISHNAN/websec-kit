---
"websec-kit": patch
---

`signToken()` and `verifyToken()` now use a claims type declared in
websec-kit (same shape as jose's `JWTPayload`), so the CommonJS type
declarations no longer import from the ESM-only `jose`. TypeScript
projects that compile to CommonJS with `node16` resolution failed with
TS1479 before.
