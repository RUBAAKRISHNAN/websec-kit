# Releasing

The four published packages (`websec-kit`, `@websec-kit/core`,
`@websec-kit/frontend`, `@websec-kit/cli`) always share one version (changesets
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
   checks that no example or test file is in any package), then
   `scripts/check-release.mjs`: the four versions are equal and plain
   `x.y.z` (pre-releases are refused), the CLI's `VERSION` matches, each
   `repository` field points at this repository, the tag is exactly
   `v<version>`, and the tagged commit is on `main`. Then it packs each
   package **once** with `npm pack`, runs `npm publish --dry-run` on the
   tarball, records the SHA-256 of each, and uploads them as an artifact.
2. `publish`: waits for approval on the `npm-publish` environment, downloads
   those exact tarballs, checks their SHA-256 sums, and publishes core,
   frontend, express and cli, in that order, with provenance. It does not
   check out the repository or install anything, so no dependency's install
   script ever runs next to the OIDC token that this job can request.

A manual run (Actions → Release → Run workflow) is a **dry run by default**:
it runs only `verify`. Unticking `dry_run` publishes only when the run is
started on a `v*` tag, and still needs the environment approval.

## One-time setup (by hand)

1. **Environment.** Settings → Environments → New environment
   `npm-publish`: add yourself as a **required reviewer**, tick "Prevent
   self-review" if there is another maintainer, and limit deployment
   branches and tags to the tag pattern `v*`.
2. **First publish.** npm trusted publishing is configured per package on
   npmjs.com, so each package must exist first. Choose one; the
   recommendation is the first (no token ever exists, and only 0.1.0 lacks
   provenance):
   - publish 0.1.0 of each package once by hand, with 2FA, from a clean
     checkout of the tag: run `npm ci`, `npm run build` and
     `npm run pack:all`, then publish the **tarballs** in
     `release-tarballs/`, in the order core, frontend, express, cli:
     `npm publish release-tarballs/<file>.tgz --access public --provenance=false`.
     Don't publish with `--workspace` or from the package folder: on
     Windows (npm 11.19) that removes the CLI's `bin` from the published
     manifest ("bin[websec] script name dist/index.js was invalid and
     removed"), so `websec` would not install as a command. The tarball
     keeps it, and it is also what the Release workflow publishes.
     `--provenance=false` is needed because `publishConfig` asks for
     provenance, which only a CI provider (GitHub Actions OIDC) can create;
     without it the publish fails on your machine. This first version has
     no provenance; or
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

`scripts/check-release.mjs` refuses an `OWNER/REPO` placeholder in the
four `package.json` files (they point at `RUBAAKRISHNAN/websec-kit`).

## If a release stops halfway

npm versions can't be overwritten, so a failed run may leave some packages
published at the new version and others not. Don't delete the tag or reuse
the version. Check which are missing
(`npm view <package>@<version> version`). Re-running the `publish` job helps
only if nothing was published yet: it stops at the first package that
already exists. Otherwise publish the missing ones by hand, in order, with
2FA, from the tarballs in the run's `release-tarballs` artifact (check them
against its `SHA256SUMS` first).
If a published package is broken, `npm deprecate` it and release the next
patch version; unpublishing is limited by npm's policy and breaks users.
TODO: make the publish loop skip versions that already exist, so a re-run
finishes the release by itself.

Requirements (npm docs): npm CLI 11.5.1+ and Node 22.14.0+ on a
GitHub-hosted runner; the release workflow uses Node 24 and checks the npm
version before publishing. Provenance is not generated for private
repositories.
