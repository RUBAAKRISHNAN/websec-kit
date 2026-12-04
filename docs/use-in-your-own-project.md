# Use websec-kit in your own project (before it is on npm)

websec-kit is not published to npm yet. Until it is, the reliable way to
use it in another project is to **pack the packages into `.tgz` files here
and install those files there**. This is exactly what `npm install` does
with a published package, minus the registry.

The steps below are for PowerShell on Windows; the same commands work in
any shell with `/` instead of `\`.

## 1. Build and pack (in this repository)

```powershell
cd "D:\path\to\websec-kit"
npm ci
npm run build
npm run pack:all
```

`pack:all` writes four files to `release-tarballs\` (ignored by git):

| File                            | Package                                            |
| ------------------------------- | -------------------------------------------------- |
| `websec-kit-0.0.0.tgz`          | `websec-kit`: the Express middleware               |
| `websec-kit-core-0.0.0.tgz`     | `@websec-kit/core`: needed by `websec-kit`         |
| `websec-kit-frontend-0.0.0.tgz` | `@websec-kit/frontend`: browser helpers (optional) |
| `websec-0.0.0.tgz`              | `websec`: the CLI (optional)                       |

The version in the file names follows `package.json`.

## 2. Install into your project

Install `core` together with `websec-kit` (in one command), because
`websec-kit` depends on it and npm can't find it in the registry yet:

```powershell
cd "D:\path\to\my-app"
$kit = "D:\path\to\websec-kit\release-tarballs"
npm install "$kit\websec-kit-core-0.0.0.tgz" "$kit\websec-kit-0.0.0.tgz"
```

Optional extras:

```powershell
npm install "$kit\websec-kit-frontend-0.0.0.tgz"
npm install --save-dev "$kit\websec-0.0.0.tgz"
```

npm records the absolute file paths in your `package.json` and
lockfile. That is fine on your machine; don't commit them to a shared
repository (teammates and CI won't have the files).

Express itself is a peer dependency: install it as usual
(`npm install express`) if your project doesn't have it.

## 3. Wire it up

```js
const express = require("express");
const { websec } = require("websec-kit");

const app = express();
const security = websec(); // checks the config and secrets at startup
app.use(security);

app.get("/", (req, res) => res.json({ hello: "world" }));

app.use(security.notFound());
app.use(security.errorHandler()); // after your routes
app.listen(3000);
```

`websec.protect(app, (app) => { ...routes })` does the same placement for you; see the
[README](../README.md#quick-start).

## 4. Secrets and `NODE_ENV`

websec-kit fails closed: with `NODE_ENV` unset or `production` it refuses
to start without `SESSION_SECRET`, `CSRF_SECRET` and `JWT_SECRET` (each at
least 32 characters). Generate them once into a `.env` file that is **not**
committed:

```powershell
$secret = { node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))" }
"SESSION_SECRET=$(& $secret)", "CSRF_SECRET=$(& $secret)", "JWT_SECRET=$(& $secret)" |
  Set-Content -Encoding utf8 .env
Add-Content .gitignore ".env"
```

Run with the secrets loaded by Node itself:

```powershell
node --env-file=.env server.js
```

For local development only, `$env:NODE_ENV = "development"` relaxes the
secret and cookie rules. Never set it in production.

## 5. Check the setup

If you installed the CLI:

```powershell
npx websec audit
npx websec audit --url http://localhost:3000
```

(`npx` here runs the copy you just installed into your project.) The score
is a sum of checks, not a security rating.

## 6. Updating

When websec-kit changes, rebuild and repack here, then reinstall the same
files there:

```powershell
cd "D:\path\to\websec-kit"
git pull
npm ci
npm run build
npm run pack:all
cd "D:\path\to\my-app"
npm install "$kit\websec-kit-core-0.0.0.tgz" "$kit\websec-kit-0.0.0.tgz"
```

While the version stays `0.0.0`, npm may keep a cached copy: if the
change doesn't show up, run `npm uninstall websec-kit @websec-kit/core`
first, then install again.

## Can I use `npm install github:USER/REPO`?

**No, not for this repository** (not tested, because the repository is
not on GitHub yet; this is based on how npm installs git dependencies).

- npm installs a git dependency from the **repository root**. Here the
  root is the private workspace root (`websec-kit-monorepo`), not the
  `websec-kit` package in `packages/express`.
- npm has no option to install one folder of a git repository. Its own
  documentation (npm 10.9.2, `npm-install.md`) describes only a branch,
  tag or commit (`#<commit-ish>`) or a version range (`#semver:`) after
  the URL.
- `dist/` is not committed, so even the right folder would have no
  built code.

**Recommended options, best first:**

1. **npm (after the first release).** `npm install websec-kit`, with
   provenance showing which commit and workflow built it
   ([release checklist](./release-checklist.md)).
2. **The tarballs from this guide**, for your own machine.
3. **Tarballs attached to a GitHub release**: anyone can then run
   `npm install https://github.com/RUBAAKRISHNAN/websec-kit/releases/download/v0.1.0/websec-kit-0.1.0.tgz`
   (plus the `core` tarball). npm checks the file against the lockfile's
   integrity hash on later installs, but nothing proves who built it, so
   prefer npm with provenance once it exists.
