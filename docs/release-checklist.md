# Release checklist (first public release, 0.1.0)

Everything here is done **by hand, by the maintainer**. Nothing in this
repository pushes, tags, logs in to npm or publishes on its own. The
detailed release mechanics are in [releasing.md](./releasing.md); this is
the ordered list for going from "local repository" to "0.1.0 on npm".

## Before you start

- [ ] **Names are still free.** Checked on 2026-12-04 (11:08 UTC) with
      `npm view` (read-only): `websec`, `websec-kit`, `@websec-kit/core` and
      `@websec-kit/frontend` all returned 404 (no such package). Names can be
      taken at any time, and npm may also refuse a name that is too similar
      to an existing one; a 404 doesn't prove the `@websec-kit` scope (npm
      org) is free. Check again right before step 7:
      `powershell
  npm view websec-kit name
  npm view websec name
  npm view @websec-kit/core name
  `
      If one is taken, stop and choose new names (see
      [phase-8-notes.md](./phase-8-notes.md#names)) before anything else.
- [ ] **Node in the engines range.** The packages declare
      `^22.22.2 || >=24.15.0`. Check with `node --version`; upgrade Node if
      it is older (this machine had 22.17.0 on 2026-12-04). npm 11.5.1+ is
      needed for trusted publishing (the release workflow checks it).

## 1. Final local checks

```powershell
npm ci
npm run check
npm run test:attacks
npm audit
npm run verify:install
npm run demo:results
```

`demo:results` regenerates the before/after table; commit it if it
changed.

## 2. Replace the placeholders

Replace `OWNER/REPO` with your GitHub `user/repository` and `@OWNER` with
your GitHub user (or team) in every file below (list from
`git grep -l "OWNER/REPO"` and `.github/CODEOWNERS` on 2026-12-04):

| File                                                                                                                         | What                                           |
| ---------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| `.github/CODEOWNERS`                                                                                                         | `@OWNER` (4 lines)                             |
| `.github/ISSUE_TEMPLATE/config.yml`                                                                                          | security-advisory link                         |
| `README.md`                                                                                                                  | CI badge and links                             |
| `docs/ci-security.md`                                                                                                        | the setup steps that mention the placeholders  |
| `docs/releasing.md`                                                                                                          | the note about `check-release.mjs`             |
| `docs/use-in-your-own-project.md`                                                                                            | the GitHub release download URL                |
| `packages/core/package.json`, `packages/express/package.json`, `packages/frontend/package.json`, `packages/cli/package.json` | `repository.url`, `bugs.url`, `homepage`       |
| `packages/core/README.md`, `packages/express/README.md`, `packages/frontend/README.md`, `packages/cli/README.md`             | links to the project README                    |
| `tests/packages.test.ts`                                                                                                     | the `PLACEHOLDER` constant (the expected repo) |
| `scripts/check-release.mjs`                                                                                                  | keep the check: it refuses the placeholder     |

Then run `npm run check` again and commit.

## 3. Create the GitHub repository and push

- [ ] Create a **public** repository (provenance is not generated for
      private ones). Don't add a README or license there; this repository
      has them.
- [ ] `git remote add origin https://github.com/<user>/<repo>.git`, then
      `git push -u origin main`.

## 4. GitHub settings

- [ ] **Actions:** check that CI and Security run green on `main`
      (Actions tab). Fix anything before going on.
- [ ] **Branch protection** for `main` (Settings → Rules → Rulesets):
      require a pull request, require the CI checks, block force pushes
      and deletion. Add a tag ruleset for `v*` that only you can create.
- [ ] **Private vulnerability reporting:** Settings → Code security →
      enable it ([SECURITY.md](../SECURITY.md) points there).
- [ ] **Environment `npm-publish`:** Settings → Environments, required
      reviewer = you, deployments limited to tags `v*`
      ([releasing.md](./releasing.md#one-time-setup-by-hand)).

## 5. npm account and organisation

- [ ] npm account with **2FA on** (security key or authenticator app).
- [ ] Create the npm organisation `websec-kit` (free, public packages):
      it owns the `@websec-kit/` scope.

## 6. Version

```powershell
npm run release:version
npm run check
git commit -am "release: v0.1.0"
```

`release:version` applies the changesets in `.changeset/` (0.1.0 for
all four packages, plus the changelog entries) and syncs the CLI version.
Read the generated `CHANGELOG.md` files before committing.

## 7. First publish, then trusted publishing

npm trusted publishing is set per package, so each package must exist
first. Follow [releasing.md](./releasing.md#one-time-setup-by-hand),
option 1 (recommended): publish 0.1.0 by hand, with 2FA, from a clean
checkout of the release commit, in the order core, frontend, express, cli,
with `--provenance=false` (provenance can only be made in CI; the
packages' `publishConfig` asks for it, so a local publish fails without
this flag).
Then, on npmjs.com, for each package:

- [ ] Settings → Trusted Publisher → GitHub Actions: your user and
      repository, workflow `release.yml`, environment `npm-publish`.
- [ ] Publishing access → "Require two-factor authentication and
      disallow tokens".

## 8. Tag and approve

```powershell
git tag v0.1.0
git push origin main v0.1.0
```

For 0.1.0 (already published by hand) the Release workflow's publish job
stops at the first package that exists; that is expected. From 0.1.1 on,
the tag push runs Release, which waits for your approval on the
`npm-publish` environment and then publishes with provenance.

## First 24 hours

- [ ] `npm view websec-kit` shows 0.1.0, the right repository and (from
      the next release on) provenance.
- [ ] Install from npm in an empty folder and run the README quick start.
- [ ] `npm audit signatures` in that folder: all packages verified.
- [ ] Update the README status line ("not published yet") in all READMEs
      and the CLI README warning; release it as the next patch.
- [ ] Watch the repository: issues, security reports, Dependabot pull
      requests, and the first scheduled Security run.
- [ ] If something is broken: `npm deprecate` the version and release a
      fix; don't unpublish ([releasing.md](./releasing.md#if-a-release-stops-halfway)).
