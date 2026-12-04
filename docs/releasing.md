# Releasing

The four published packages (`websec-kit`, `@websec-kit/core`,
`@websec-kit/frontend`, `websec`) always share one version (changesets
`fixed` group), because `websec init` installs the exactly matching
`websec-kit`. The example apps are private and never versioned or published.

Nothing publishes from a developer's machine: there is no `publish` script.
Publishing happens only in `.github/workflows/release.yml`, from a `v*` tag,
after a reviewer approves the `npm-publish` environment.

## Day to day

When a change affects a published package, add a changeset:

```sh
npm run changeset      # pick the bump (patch/minor/major) and describe the change
```

## Cutting a release

```sh
npm run release:version   # applies the changesets: bumps all four packages,
                          # writes CHANGELOG.md files, syncs packages/cli/src/version.ts,
                          # refreshes package-lock.json
npm run check
npm run test:attacks
git commit -am "release: vX.Y.Z"
git tag vX.Y.Z            # must equal the new version
git push origin main vX.Y.Z
```

The tag push starts **Release**:

1. `verify`: `npm ci`, `npm run check`, `npm run test:attacks` (which also
   checks that no example or test file is in any package), the lockstep and
   tag check (`scripts/check-release.mjs`), and `npm pack --dry-run` plus
   `npm publish --dry-run` for each package.
2. `publish`: waits for approval on the `npm-publish` environment, then
   publishes core, frontend, express and cli, in that order, with provenance.

A manual run (Actions → Release → Run workflow) is a **dry run by default**:
it runs only `verify`. Unticking `dry_run` publishes only when the run is
started on a `v*` tag, and still needs the environment approval.

## One-time setup (by hand)

1. **Environment.** Settings → Environments → New environment
   `npm-publish`: add yourself as a **required reviewer**, tick "Prevent
   self-review" if there is another maintainer, and limit deployment
   branches and tags to the tag pattern `v*`.
2. **First publish.** npm trusted publishing is configured per package on
   npmjs.com, so each package must exist first. Choose one (see the Phase 6
   report for the recommendation):
   - publish 0.1.0 of each package once by hand, with 2FA, from a clean
     checkout of the tag: run `npm ci` and `npm run build`, then for core,
     frontend, express and cli in that order:
     `npm publish --access public --workspace packages/<pkg>`.
     This first version has no provenance; or
   - use a short-lived granular access token (publish only, these four
     packages, 7-day expiry) for that one release, then delete it. The
     workflow would need a small change for this; it currently has no token.
3. **Trusted publishing.** For each of the four packages on npmjs.com:
   Settings → Trusted Publisher → GitHub Actions: your user, repository,
   workflow filename `release.yml`, environment `npm-publish`, allowed action
   `npm publish`.
4. **Lock it down.** For each package: Settings → Publishing access →
   "Require two-factor authentication and disallow tokens". Trusted
   publishing keeps working.

Requirements (npm docs): npm CLI 11.5.1+ and Node 22.14.0+ on a
GitHub-hosted runner; the release workflow uses Node 24 and checks the npm
version before publishing. Provenance is not generated for private
repositories.
