/*
 * npm run verify:install
 *
 * Proves the packages work when installed the way a user installs them,
 * outside this repository: no workspace links, no TypeScript paths, only
 * the four packed tarballs.
 *
 *   1. Pack websec-kit, @websec-kit/core, @websec-kit/frontend and websec.
 *   2. In a new temp project (under the OS temp folder, never in the repo),
 *      install the tarballs plus Express (the lockfile's version).
 *      npm's cache is tried first (--offline); only if something is missing
 *      is the registry used. Install scripts are always off.
 *   3. require() and import work for websec-kit, core and frontend.
 *   4. A strict TypeScript file type-checks under "node16" and "bundler"
 *      resolution, with this repository's TypeScript (absolute path).
 *   5. A tiny app on 127.0.0.1 in production mode (throwaway random
 *      secrets): security headers present, a POST without
 *      a CSRF token is refused, errors hide the stack trace; the same app
 *      without NODE_ENV and secrets refuses to start.
 *   6. websec --version and websec audit run.
 *
 * The temp folder is removed at the end, pass or fail. Nothing is
 * published. Takes about a minute, so it is not part of `npm run check`.
 */
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ROOT, npm, packAll } from "./pack-lib.mjs";

const started = Date.now();
/** @type {string[]} */
const passed = [];

/**
 * Records a passed check, or throws with the reason.
 * @param {string} name
 * @param {boolean} ok
 * @param {string} [detail]
 */
function check(name, ok, detail = "") {
  if (!ok) throw new Error(`FAILED: ${name}${detail === "" ? "" : `\n${detail}`}`);
  passed.push(name);
}

/** The environment for child processes: no secrets from this shell. */
function cleanEnv(/** @type {Record<string, string>} */ extra = {}) {
  const dropped = new Set(["SESSION_SECRET", "CSRF_SECRET", "JWT_SECRET", "NODE_ENV"]);
  const kept = Object.entries(process.env).filter(([key]) => !dropped.has(key.toUpperCase()));
  return { ...Object.fromEntries(kept), ...extra };
}

/**
 * Runs node with arguments in the temp project.
 * @param {string} cwd
 * @param {string[]} args
 * @param {NodeJS.ProcessEnv} [env]
 */
function node(cwd, args, env = cleanEnv({ NODE_ENV: "development" })) {
  return spawnSync(process.execPath, args, { cwd, env, encoding: "utf8", timeout: 60_000 });
}

const temp = mkdtempSync(join(tmpdir(), "websec-verify-"));
try {
  // ---- 1. pack --------------------------------------------------------
  const tarballDir = join(temp, "tarballs");
  mkdirSync(tarballDir);
  const tarballs = packAll(tarballDir);
  check("packed 4 tarballs", tarballs.length === 4);

  // ---- 2. install -----------------------------------------------------
  const app = join(temp, "app");
  mkdirSync(app);
  writeFileSync(
    join(app, "package.json"),
    JSON.stringify({ name: "verify-app", version: "1.0.0", private: true }, null, 2),
  );
  const lock = /** @type {{ packages: Record<string, { version: string }> }} */ (
    JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"))
  );
  const expressVersion = lock.packages["node_modules/express"]?.version;
  if (expressVersion === undefined) throw new Error("express is not in package-lock.json");
  const installArgs = [
    "install",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--loglevel=error",
    ...tarballs.map((t) => t.file),
    `express@${expressVersion}`,
  ];
  try {
    npm([...installArgs, "--offline"], { cwd: app });
    passed.push("installed from the npm cache only (--offline)");
  } catch {
    // Something isn't cached: fetch only what is missing (still no scripts).
    npm([...installArgs, "--prefer-offline"], { cwd: app });
    passed.push("installed (cache first, registry for missing packages)");
  }

  // ---- 3. require and import -----------------------------------------
  const probe = `
    const kit = MOD("websec-kit");
    const core = MOD("@websec-kit/core");
    const fe = MOD("@websec-kit/frontend");
    if (typeof kit.websec !== "function") throw new Error("websec-kit: websec missing");
    if (typeof core.resolveConfig !== "function") throw new Error("core: resolveConfig missing");
    const clean = fe.sanitizeHtml('<img src=x onerror="alert(1)"><b>ok</b>');
    if (clean.includes("onerror") || !clean.includes("<b>ok</b>")) throw new Error("frontend: " + clean);
    console.log("ok");
  `;
  writeFileSync(join(app, "probe.cjs"), probe.replaceAll("MOD(", "require("));
  writeFileSync(
    join(app, "probe.mjs"),
    `const MOD = (name) => mods[name];\nconst mods = {\n` +
      `  "websec-kit": await import("websec-kit"),\n` +
      `  "@websec-kit/core": await import("@websec-kit/core"),\n` +
      `  "@websec-kit/frontend": await import("@websec-kit/frontend"),\n};\n` +
      probe,
  );
  for (const file of ["probe.cjs", "probe.mjs"]) {
    const result = node(app, [file]);
    check(
      `${file.endsWith(".cjs") ? "require()" : "import"} works for websec-kit, core, frontend`,
      result.status === 0 && result.stdout.trim() === "ok",
      result.stderr,
    );
  }

  // ---- 4. strict TypeScript, node16 and bundler ----------------------
  // Express's types come from this repository's @types (the temp project
  // installs no @types packages); everything else resolves inside the temp
  // project, from the installed tarballs.
  const types = join(ROOT, "node_modules", "@types").replaceAll("\\", "/");
  const typed = `
import express from "express";
import { websec, type WebsecUserConfig } from "websec-kit";
import { resolveConfig } from "@websec-kit/core";
import { sanitizeHtml } from "@websec-kit/frontend";

const config: WebsecUserConfig = {
  headers: { permissionsPolicy: { features: { geolocation: ["self"] } } },
};
const app = express();
const security = websec(config);
app.use(security);
app.use(security.errorHandler());
export const html: string = sanitizeHtml("<b>x</b>");
export const limit: number = resolveConfig(config, { env: { NODE_ENV: "test" } }).rateLimit.global.limit;
// @ts-expect-error unknown options must be type errors
export const bad: WebsecUserConfig = { headers: { notAnOption: true } };
`;
  writeFileSync(join(app, "typed.mts"), typed);
  writeFileSync(
    join(app, "typed-require.cts"),
    `import kit = require("websec-kit");\nexport const fn: typeof kit.websec = kit.websec;\n`,
  );
  /** @param {Record<string, unknown>} options */
  const tsconfig = (options) =>
    JSON.stringify({
      compilerOptions: {
        strict: true,
        noEmit: true,
        target: "ES2022",
        lib: ["ES2022", "DOM"],
        typeRoots: [types],
        types: ["node"],
        paths: { express: [`${types}/express/index.d.ts`] },
        ...options,
      },
      files: options["module"] === "node16" ? ["typed.mts", "typed-require.cts"] : ["typed.mts"],
    });
  writeFileSync(
    join(app, "tsconfig.node16.json"),
    tsconfig({ module: "node16", moduleResolution: "node16" }),
  );
  writeFileSync(
    join(app, "tsconfig.bundler.json"),
    tsconfig({ module: "esnext", moduleResolution: "bundler", allowImportingTsExtensions: false }),
  );
  const tsc = join(ROOT, "node_modules", "typescript", "bin", "tsc");
  for (const mode of ["node16", "bundler"]) {
    const result = node(app, [tsc, "-p", `tsconfig.${mode}.json`]);
    check(`strict TypeScript check (${mode})`, result.status === 0, result.stdout + result.stderr);
  }

  // ---- 5. a tiny app on loopback ------------------------------------
  writeFileSync(
    join(app, "server.cjs"),
    `
const express = require("express");
const { websec } = require("websec-kit");
const app = express();
const security = websec();
app.use(security);
app.get("/", (req, res) => res.json({ hello: "world" }));
app.post("/data", (req, res) => res.json({ saved: true }));
app.get("/boom", () => { throw new Error("secret detail /srv/app/config.json"); });
app.use(security.notFound());
app.use(security.errorHandler());
const server = app.listen(0, "127.0.0.1", () => {
  console.log("URL http://127.0.0.1:" + server.address().port);
});
`,
  );
  const child = spawn(process.execPath, ["server.cjs"], {
    cwd: app,
    // Production (strict) mode, with throwaway random secrets made just for
    // this run: the way the app would really be deployed.
    env: cleanEnv({
      NODE_ENV: "production",
      SESSION_SECRET: randomBytes(32).toString("hex"),
      CSRF_SECRET: randomBytes(32).toString("hex"),
      JWT_SECRET: randomBytes(32).toString("hex"),
    }),
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    const base = await new Promise((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error(`server did not start:\n${out}`)), 20_000);
      child.stdout.on("data", (/** @type {Buffer} */ chunk) => {
        out += chunk.toString();
        const match = /URL (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
        if (match?.[1] !== undefined) {
          clearTimeout(timer);
          resolve(match[1]);
        }
      });
      child.on("exit", (code) => reject(new Error(`server exited (${String(code)}):\n${out}`)));
    });
    const home = await fetch(`${String(base)}/`);
    const h = home.headers;
    check(
      "security headers present (CSP, Permissions-Policy, nosniff, frame, HSTS)",
      home.status === 200 &&
        (h.get("content-security-policy") ?? "").includes("default-src 'self'") &&
        (h.get("permissions-policy") ?? "").includes("camera=()") &&
        h.get("x-content-type-options") === "nosniff" &&
        h.get("x-frame-options") === "DENY" &&
        h.get("strict-transport-security") !== null &&
        h.get("x-powered-by") === null,
      JSON.stringify(Object.fromEntries(h)),
    );
    const forged = await fetch(`${String(base)}/data`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ x: 1 }),
    });
    check("forged POST (no CSRF token) is refused with 403", forged.status === 403);
    const boom = await fetch(`${String(base)}/boom`);
    const text = await boom.text();
    check(
      "errors hide the stack trace and message",
      boom.status === 500 && !text.includes("secret detail") && !/\bat .+:\d+:\d+/.test(text),
      text,
    );
  } finally {
    child.kill();
  }
  const strict = node(app, ["server.cjs"], cleanEnv());
  check(
    "strict mode (NODE_ENV unset, no secrets) refuses to start",
    strict.status !== 0 && /SESSION_SECRET|CSRF_SECRET|secret/i.test(strict.stderr),
    strict.stdout + strict.stderr,
  );

  // ---- 6. the CLI ----------------------------------------------------
  const cli = join(app, "node_modules", "@websec-kit", "cli", "dist", "index.js");
  const cliVersion = JSON.parse(
    readFileSync(join(app, "node_modules", "@websec-kit", "cli", "package.json"), "utf8"),
  ).version;
  const version = node(app, [cli, "--version"]);
  check(
    "websec --version",
    version.status === 0 && version.stdout.trim() === cliVersion,
    version.stdout + version.stderr,
  );
  const audit = node(app, [cli, "audit", "--dir", app, "--json"]);
  /** @type {{ score?: unknown }} */
  let report = {};
  try {
    report = JSON.parse(audit.stdout);
  } catch {
    // reported below
  }
  check(
    "websec audit runs and prints a JSON report",
    typeof report.score === "number",
    audit.stdout.slice(0, 2000) + audit.stderr,
  );
} finally {
  rmSync(temp, { recursive: true, force: true });
}

for (const name of passed) console.log(`ok  ${name}`);
console.log(
  `verify:install passed ${passed.length} checks in ${Math.round((Date.now() - started) / 1000)}s`,
);
