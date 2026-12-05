# Use websec-kit in your own project from local tarballs

websec-kit is on npm: in most projects just run
`npm install websec-kit express` (and `@websec-kit/frontend`,
`@websec-kit/cli` if you want them). This guide is for testing an
**unreleased** change from this repository in another project: **pack the
packages into `.tgz` files here and install those files there**. This is
exactly what `npm install` does with a published package, minus the
registry.

The steps below are for PowerShell on Windows; the same commands work in
any shell with `/` instead of `\`.

## 0. Requirements

- Node.js `^22.22.2 || >=24.15.0`.
- Express `^4.21.0` or 5 (a peer dependency). Older 4.x apps must upgrade
  Express first; npm only warns about the mismatch.
- To use `validate()`: a [Standard Schema](https://standardschema.dev)
  library installed by your app. websec-kit is tested with zod `4.6.7`
  (`npm install zod@4.6.7`); don't rely on the copy npm installs for
  `@websec-kit/core`.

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
| `websec-kit-0.1.0.tgz`          | `websec-kit`: the Express middleware               |
| `websec-kit-core-0.1.0.tgz`     | `@websec-kit/core`: needed by `websec-kit`         |
| `websec-kit-frontend-0.1.0.tgz` | `@websec-kit/frontend`: browser helpers (optional) |
| `websec-kit-cli-0.1.0.tgz`      | `@websec-kit/cli`: the `websec` CLI (optional)     |

The version in the file names follows `package.json`.

## 2. Install into your project

Install `core` together with `websec-kit` (in one command), because
`websec-kit` depends on it and npm can't find it in the registry yet:

```powershell
cd "D:\path\to\my-app"
$kit = "D:\path\to\websec-kit\release-tarballs"
npm install "$kit\websec-kit-core-0.1.0.tgz" "$kit\websec-kit-0.1.0.tgz"
```

Optional extras:

```powershell
npm install "$kit\websec-kit-frontend-0.1.0.tgz"
npm install --save-dev "$kit\websec-kit-cli-0.1.0.tgz"
```

npm records the absolute file paths in your `package.json` and
lockfile. That is fine on your machine; don't commit them to a shared
repository (teammates and CI won't have the files).

Express itself is a peer dependency: install it as usual
(`npm install express`) if your project doesn't have it.

**What npm downloads.** The tarballs come from this folder, but their own
dependencies come from the npm registry, at exact versions: zod,
helmet, cors, csrf-csrf, express-rate-limit, hpp, cookie-parser,
dompurify, jsdom, jose, pino, pino-http and argon2 (plus theirs).
`argon2` is a native addon with an install script. npm 11 skips install
scripts that are not approved (`npm install-scripts ls`) and so does
`--ignore-scripts`; argon2 then loads its bundled prebuilt binary, which
exists for the usual platforms. Check it once:

```powershell
node -e "require('argon2'); console.log('argon2 ok')"
```

If that fails, approve the script (`npm install-scripts approve argon2`)
or install build tools, or don't use `hashPassword()`.

**The CLI and `--omit=dev`.** `npm install --save-dev websec-kit-cli-0.1.0.tgz`
records the CLI but installs nothing when dev dependencies are omitted
(`--omit=dev`, `NODE_ENV=production`), and old apps often can't install
their devDependencies at all. Then install the CLI in its own folder:

```powershell
mkdir tools\websec-cli; cd tools\websec-cli
'{ "private": true }' | Set-Content package.json
npm install "$kit\websec-kit-cli-0.1.0.tgz"
```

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

**Server-rendered apps** (templates with `<form method="post">` and many
static files) usually need two more lines; see the README recipes
[Server-rendered HTML forms](../README.md#server-rendered-html-forms)
(`csrf.bodyField`) and
[Static files and the global limit](../README.md#static-files-and-the-global-limit)
(`rateLimit.global.skip`). The
[NodeGoat results](./results-nodegoat.md) show both in a real app.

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

**Production mode needs HTTPS.** In production, cookies are `Secure`, and
session libraries such as express-session do not send a `Secure` cookie
over plain HTTP: logins seem to work but the session never sticks. To test
production mode on your machine, serve HTTPS on localhost with a
self-signed certificate (kept out of git):

```powershell
mkdir .local-tls   # add ".local-tls/" to .gitignore
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=127.0.0.1" `
  -addext "subjectAltName=IP:127.0.0.1" -keyout .local-tls/key.pem -out .local-tls/cert.pem
```

```js
const https = require("node:https");
const fs = require("node:fs");
https
  .createServer(
    { key: fs.readFileSync(".local-tls/key.pem"), cert: fs.readFileSync(".local-tls/cert.pem") },
    app,
  )
  .listen(3000, "127.0.0.1");
```

Node clients (tests, `websec audit`) trust it with
`$env:NODE_EXTRA_CA_CERTS = ".local-tls/cert.pem"`. Behind a real TLS proxy,
set `trustProxy` to the number of proxies instead (see the README).

## 5. Check the setup

If you installed the CLI:

```powershell
node node_modules/@websec-kit/cli/dist/index.js audit
node node_modules/@websec-kit/cli/dist/index.js audit --url http://localhost:3000
```

(Or add `"audit": "websec audit"` to your `package.json` scripts and run
`npm run audit`; with the CLI in `toolswebsec-cli`, use
`node tools/websec-cli/node_modules/@websec-kit/cli/dist/index.js audit`.) The score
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
npm install "$kit\websec-kit-core-0.1.0.tgz" "$kit\websec-kit-0.1.0.tgz"
```

While the version stays `0.0.0`, npm may keep a cached copy: if the
change doesn't show up, run `npm uninstall websec-kit @websec-kit/core`
first, then install again.

## Can I use `npm install github:USER/REPO`?

**No, not for this repository** (this is based on how npm installs git
dependencies).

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

1. **npm.** `npm install websec-kit` (0.1.0 was published by hand,
   without provenance; later releases from CI have provenance).
2. **The tarballs from this guide**, for your own machine.
3. **Tarballs attached to a GitHub release**: anyone can then run
   `npm install https://github.com/RUBAAKRISHNAN/websec-kit/releases/download/v0.1.0/websec-kit-0.1.0.tgz`
   (plus the `core` tarball). npm checks the file against the lockfile's
   integrity hash on later installs, but nothing proves who built it, so
   prefer npm with provenance once it exists.
