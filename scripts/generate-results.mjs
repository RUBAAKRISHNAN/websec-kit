// Before/after results: runs the real `websec audit` (static + live) against
// both demo apps and writes docs/results.md from what it reports. Nothing in
// the results file is typed by hand.
//
//   npm run build          (once: the script uses the built CLI and packages)
//   npm run demo:results
//
// Plain Node, no downloads. Both apps run inside this process on 127.0.0.1
// with an OS-chosen port, and are stopped at the end.

import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { Writable } from "node:stream";
import { promisify } from "node:util";
import pino from "pino";

const run = promisify(execFile);
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const cli = join(root, "packages", "cli", "dist", "index.js");
const outDir = join(root, "docs", "results");
const SEVERITIES = ["critical", "high", "medium", "low"];

if (!existsSync(cli) || !existsSync(join(root, "packages", "express", "dist", "index.js"))) {
  process.stderr.write("Build first: npm run build\n");
  process.exit(2);
}

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const version = (path) => readJson(join(root, path, "package.json")).version;
const quiet = () => undefined;

/** Fresh random secrets for the protected app's strict (production) mode. */
const secrets = () => {
  const s = () => randomBytes(32).toString("base64url");
  return { NODE_ENV: "production", SESSION_SECRET: s(), CSRF_SECRET: s(), JWT_SECRET: s() };
};

/** Runs the built CLI: static scan of the app's folder, live checks against its URL. */
async function audit(dir, url) {
  const { stdout } = await run(
    process.execPath,
    [cli, "audit", "--dir", dir, "--url", url, "--json"],
    { cwd: root, maxBuffer: 20 * 1024 * 1024, env: { ...process.env, NO_COLOR: "1" } },
  );
  return JSON.parse(stdout);
}

const apps = [
  {
    name: "vulnerable",
    dir: join(root, "examples", "vulnerable-app"),
    start: async () =>
      (await import("../examples/vulnerable-app/src/start.js")).start({ env: {}, log: quiet }),
  },
  {
    name: "protected",
    dir: join(root, "examples", "protected-app"),
    start: async () =>
      (await import("../examples/protected-app/src/start.js")).start({
        env: secrets(),
        // websec-kit logs through a child of this logger at its own level, so
        // the output is discarded here rather than by level.
        logger: pino(new Writable({ write: (_chunk, _encoding, done) => done() })),
        log: quiet,
      }),
  },
];

/** @type {Record<string, any>} */
const reports = {};
for (const app of apps) {
  const server = await app.start();
  try {
    process.stderr.write(`Auditing the ${app.name} app (${server.url})...\n`);
    reports[app.name] = await audit(app.dir, server.url);
  } finally {
    await server.close();
  }
}

mkdirSync(outDir, { recursive: true });
for (const [name, report] of Object.entries(reports)) {
  // Folder and URL are machine-specific; keep the saved JSON portable.
  const portable = {
    ...report,
    scannedDir: relative(root, report.scannedDir).split("\\").join("/"),
    checkedUrl: report.checkedUrl === undefined ? undefined : "http://127.0.0.1:<port>/",
  };
  writeFileSync(join(outDir, `${name}.json`), `${JSON.stringify(portable, null, 2)}\n`);
}

const counts = (report) =>
  Object.fromEntries(
    SEVERITIES.map((s) => [s, report.findings.filter((f) => f.severity === s).length]),
  );
const before = reports.vulnerable;
const after = reports.protected;
const cb = counts(before);
const ca = counts(after);
const date = new Date().toISOString().slice(0, 10);
const cell = (text) => String(text).replaceAll("|", "\\|").replaceAll("\n", " ");
const uniqueById = (findings) => [...new Map(findings.map((f) => [f.id, f])).values()];

/**
 * Why the protected app is not at 100: an explanation per finding, checked
 * against the code it points at (never assumed).
 */
const protectedSource = readFileSync(
  join(root, "examples", "protected-app", "src", "app.js"),
  "utf8",
).split("\n");
const limitsStart = protectedSource.findIndex((l) => l.includes("options.limitsDemo === true"));
const limitsEnd = protectedSource.findIndex((l) => l.includes("security.notFound()"));
function explain(finding) {
  const line = Number(/:(\d+)$/.exec(finding.location ?? "")?.[1] ?? 0) - 1;
  if (finding.id === "sql-string-building" && line > limitsStart && line < limitsEnd) {
    return "Deliberate: this is the test-only `/limits/search-concat` route (off unless `createApp({ limitsDemo: true })`), which exists to show that the kit cannot make concatenated SQL safe. Every real route uses parameters.";
  }
  if (finding.id === "node-env-not-production") {
    return "True: nothing in the project sets NODE_ENV=production. The README tells you to set it where the app runs; doing it in an npm script needs shell-specific syntax, which this project avoids. websec-kit itself treats an unset NODE_ENV as production.";
  }
  return "Not explained: look into this finding.";
}

const lines = [
  "# Before and after: websec audit on the demo apps",
  "",
  "<!-- Generated by scripts/generate-results.mjs. Do not edit by hand: run `npm run demo:results`. -->",
  "",
  `Generated on ${date} by running the real \`websec audit\` (static and live checks) against`,
  "both demo apps on 127.0.0.1. The raw reports are in [`results/`](results/).",
  "",
  "| | vulnerable-app (before) | protected-app (after) |",
  "| --- | --- | --- |",
  `| **Score** | **${before.score}/100** | **${after.score}/100** |`,
  ...SEVERITIES.map((s) => `| ${s} findings | ${cb[s]} | ${ca[s]} |`),
  `| checks skipped | ${before.skipped.length} | ${after.skipped.length} |`,
  "",
  "## What the vulnerable app gets",
  "",
  "Each check counts once in the score, however many places it fires.",
  "",
  "| Severity | Finding | Where |",
  "| --- | --- | --- |",
  ...uniqueById(before.findings).map(
    (f) => `| ${f.severity} | ${cell(f.title)} | ${cell(f.location ?? "")} |`,
  ),
  "",
  "## What the protected app still gets",
  "",
  ...(after.findings.length === 0
    ? ["Nothing."]
    : [
        "| Severity | Finding | Where | Why |",
        "| --- | --- | --- | --- |",
        ...after.findings.map(
          (f) =>
            `| ${f.severity} | ${cell(f.title)} | ${cell(f.location ?? "")} | ${cell(explain(f))} |`,
        ),
      ]),
  "",
  "## Skipped checks",
  "",
  "| App | Check | Why |",
  "| --- | --- | --- |",
  ...[
    ...before.skipped.map((s) => ["vulnerable", s]),
    ...after.skipped.map((s) => ["protected", s]),
  ].map(([app, s]) => `| ${app} | ${s.id} | ${cell(s.reason)} |`),
  "",
  "## What the audit cannot see",
  "",
  "`websec audit` is a set of heuristics. It checks code patterns and what a server",
  "sends back to a few GET requests. It cannot tell, for example:",
  "",
  "- whether every route checks **who owns** the data it returns (IDOR);",
  "- whether SQL is safe when it is built in ways its patterns don't match;",
  "- whether stored user content is **escaped when it is rendered**;",
  "- how passwords are stored, or whether sessions are random and rotated at login;",
  "- whether CSRF protection is actually enforced on every state-changing route;",
  "- anything about business logic.",
  "",
  "In this run it also **missed** real flaws of the vulnerable app: the stack trace",
  "from `/boom` (its error probes only request paths it can guess), the XSS on",
  "`/comments` and `/greet` (it sends no attack payloads), and the session cookie's",
  "missing flags (the cookie is only set after login, and the audit doesn't log in).",
  "",
  "Those are what [`tests/attacks`](../tests/attacks) check by actually attacking both",
  "apps. A score of 100 is not proof that an app is secure.",
  "",
  "## Reproduce",
  "",
  "```sh",
  "npm ci",
  "npm run build",
  "npm run demo:results",
  "```",
  "",
  "## Versions used",
  "",
  "| Component | Version |",
  "| --- | --- |",
  `| Node.js | ${process.version} |`,
  `| websec-kit | ${version("packages/express")} |`,
  `| @websec-kit/core | ${version("packages/core")} |`,
  `| @websec-kit/frontend | ${version("packages/frontend")} |`,
  `| websec (CLI) | ${version("packages/cli")} |`,
  `| express | ${readJson(join(root, "node_modules", "express", "package.json")).version} |`,
  "",
];
writeFileSync(join(root, "docs", "results.md"), lines.join("\n"));
process.stdout.write(
  `vulnerable-app: ${before.score}/100, protected-app: ${after.score}/100. Wrote docs/results.md.\n`,
);
