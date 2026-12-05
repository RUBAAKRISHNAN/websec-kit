---
"websec": patch
---

On Windows, npm (`npm.cmd`) now runs as one checked command line instead of
a shell plus an argument array, so Node 24 no longer prints the DEP0190
deprecation warning during `websec audit` and `websec init`. Arguments are
still refused unless they are plain (no spaces, quotes or shell characters).
