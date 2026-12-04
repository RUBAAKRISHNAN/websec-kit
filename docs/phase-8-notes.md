# Phase 8 notes

Working notes for Phase 8 (decisions, publish readiness, own-project use).
Nothing in this phase published, pushed, tagged, logged in to npm or
created anything on GitHub.

## Commits

| Commit    | What                                                                           |
| --------- | ------------------------------------------------------------------------------ |
| `b100757` | Decision 1: `cookies.enabled`, `access.enabled`, `validation.enabled` removed. |
| `77463dc` | Decision 2: prototype-pollution keys refused (400 `PROTOTYPE_KEY_BLOCKED`).    |
| `abdef2a` | Decision 3: restrictive `Permissions-Policy` by default.                       |
| `3a73211` | Part A: publishing metadata, LICENSE/README per package, tarball checks.       |
| `0f99957` | Part B: `npm run verify:install`; fixed the CommonJS type declarations (jose). |
| `306c2ec` | Part C: `npm run pack:all` and `docs/use-in-your-own-project.md`.              |
| (next)    | Parts D and E: names, `docs/release-checklist.md`, these notes.                |

## Decisions, as built

- **Removed switches:** passing one throws `WebsecConfigError` ("was removed
  in 0.1.0: it never switched anything off"); all removed keys are reported
  together. Changeset: minor.
- **Prototype keys:** new step at the start of step 7, its own switch
  `sanitize.prototypeKeys.enabled`. Refused: an own `__proto__` key at any
  depth (also in arrays); a `constructor` key holding an own `prototype`;
  flat keys whose `.`/`[]` segments contain `__proto__` or
  `constructor` + `prototype`. `constructor` or `prototype` alone pass.
  Also in `guardParams()` and `guardBody()` (option `prototypeKeys`).
  Express's urlencoded parser already drops `__proto__`; Express 4's `qs`
  drops prototype keys in query strings; Express 5's simple query parser
  and `JSON.parse` keep them, which is what the step catches.
  The attack test adds a `/preferences` route to both demo apps that
  deep-merges the body into an object inheriting from **per-app** defaults
  (so the vulnerable app pollutes only its own object, never the test
  process's `Object.prototype`; an `afterEach` proves it).
- **Permissions-Policy:** names checked on MDN's Permissions-Policy page on
  2026-12-04. Default off: accelerometer, ambient-light-sensor, bluetooth,
  camera, display-capture, geolocation, gyroscope, hid, idle-detection,
  magnetometer, microphone, midi, payment, screen-wake-lock, serial, usb,
  xr-spatial-tracking. Not used: `browsing-topics`, `attribution-reporting`
  (deprecated/non-standard), `interest-cohort`, `document-domain` (not on
  MDN's list). Left at browser defaults: fullscreen, autoplay,
  picture-in-picture, encrypted-media, web-share, publickey-credentials-get.
  `"*"` must stand alone; origins must be `https://host[:port]`; feature
  names `^[a-z][a-z0-9-]*$`. ZAP rule 10063 is no longer ignored.

## Tools added

| Tool                    | Version | Publisher (npm maintainer) | Access it needs                                 |
| ----------------------- | ------- | -------------------------- | ----------------------------------------------- |
| `publint`               | 0.3.25  | bluwy                      | Reads a tarball in memory; dev dependency only. |
| `@arethetypeswrong/cli` | 0.18.5  | Andrew Branch              | Reads a local `.tgz`; dev dependency only.      |

Both exact-pinned, installed with `--ignore-scripts` (51 packages added,
`npm audit` 0). Note: `@arethetypeswrong/core` pins its own
`typescript@5.6.1-rc` (a release candidate), nested under it; it is used
only by attw and never ships.

## Tarballs (Part A)

- `exports`: "types" first inside each `import`/`require` condition (the
  nested form attw recommends for dual packages), not one top-level
  `types` key. The CLI exports only `./package.json`.
- Source maps turned off: they pointed at `src/` (not shipped) and carried
  local paths.
- Privacy check allows exactly one drive path: the CLI's documented
  `C:\Windows` fallback when `%SystemRoot%` is unset (`deps.ts`).
- Package READMEs on npm link to the project README with `OWNER/REPO` (replaced before the first push)
  URLs; the frontend README's relative link to `../express/README.md`
  won't resolve on npmjs.com (it does on GitHub).

## verify:install (Part B)

12 checks, about 55 seconds, so not part of `npm run check`. Installed
from the npm cache only (`--offline` succeeded; no network). Express types
come from this repository's `@types` (the temp project installs no
`@types` packages). The tiny app runs in production mode with throwaway
random secrets.

**Found:** websec-kit's `.d.cts` imported `JWTPayload` from `jose`, which
is ESM-only, so TypeScript projects compiling to CommonJS with `node16`
resolution failed (TS1479). Fixed with a structurally identical claims
type declared in websec-kit (no new export); a tarball test guards it.

## Names

Checked 2026-12-04 11:08 UTC with `npm view` (read-only): `websec`,
`websec-kit`, `@websec-kit/core` and `@websec-kit/frontend` all returned
404 (no such package). Caveats: names can be taken before you publish;
npm may refuse a new name that is too similar to an existing one; whether
the npm **org** `websec-kit` is free can't be told from `npm view` (only
by trying to create it).

If a name is taken, alternatives (not look-alikes of existing packages,
to be checked the same way before choosing):

- `@<your-npm-user>/websec-kit` (a personal scope: always yours);
- `express-websec-kit` with the CLI as `express-websec`;
- `secure-defaults-express`.

No rename was made; renaming needs your decision.

## github: installs (Part C)

`npm install github:USER/REPO` cannot install websec-kit from this
monorepo (untested; the repository isn't on GitHub yet): npm installs the
repository root (the private workspace root), its docs (npm 10.9.2) offer
no subfolder option, and `dist/` isn't committed. Recommended: npm with
provenance after the first release; until then the local tarballs.

## Review findings (fixed)

One reviewer subagent and `/security-review` (nothing at confidence 8 or
more). The reviewer's must-fix items, all fixed test-first:

- Quoted bracket segments (`a["__proto__"][x]`, `a['constructor']['prototype']`)
  passed the prototype-key check; quotes around a segment are now ignored.
- A `constructor` + `prototype` path split across nesting levels
  (`{"a.constructor": {"prototype": ...}}`, `{"constructor": {"prototype.x": 1}}`)
  or across two route params (`/:a/:b`) passed; the check now carries the
  parent key's last segment, and `guardParams()` also checks all params in
  order.
- `publishConfig.provenance: true` makes the documented manual first
  publish fail on a local machine; the manual command now passes
  `--provenance=false` (releasing.md, release-checklist.md).

## Out of order or not done

- Node on this machine is 22.17.0, below the packages' own engines range
  (`^22.22.2 || >=24.15.0`); everything still ran and passed here.
  Upgrading Node is step 1 of the release checklist.
  **Resolved after the phase:** Node 24.22.3 (npm 11.19.1) installed with
  winget (`OpenJS.NodeJS.24`, replacing 22.17.0); on it `npm ci`,
  `npm run check` (1214 passed), attacks (195), `npm audit` (0) and
  `verify:install` (12/12) all pass. Node 24 matches the CI and release
  workflows.
