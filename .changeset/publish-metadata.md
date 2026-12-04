---
"@websec-kit/core": patch
"websec-kit": patch
"@websec-kit/frontend": patch
"websec": patch
---

Publishing metadata: keywords, homepage, bugs, author, engines and
`publishConfig` (public access, npm provenance) on every package; each
tarball now ships its README and LICENSE. Source maps are no longer built
or shipped (they pointed at sources that are not published).
