import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { scanProject } from "../src/audit/files";
import { checkDependencies } from "../src/audit/static/dependencies";
import { checkEnvFiles } from "../src/audit/static/envFiles";
import { checkEval } from "../src/audit/static/evalUse";
import { checkNodeEnv } from "../src/audit/static/nodeEnv";
import { checkProtections } from "../src/audit/static/protections";
import { checkSecrets } from "../src/audit/static/secrets";
import { checkSqlStrings } from "../src/audit/static/sqlStrings";
import type { CheckResult } from "../src/audit/types";
import { realDeps } from "../src/deps";
import { fakeDeps, pkg, project } from "./helpers";

/*
 * Fake secrets are assembled at runtime so this file itself contains
 * nothing a secret scanner would flag.
 */
const FAKE = {
  aws: "AKIA" + "Q".repeat(16),
  stripe: "sk_" + "live_" + "a1".repeat(12),
  github: "ghp" + "_" + "b2".repeat(18),
  slack: "xox" + "b-" + "1234567890-abcdef",
  pem: "-----BEGIN " + "RSA PRIVATE KEY-----",
  generic: "Sup3r" + "SecretValue!42",
};

const ids = (result: CheckResult) => result.findings.map((f) => f.id);
const scan = (files: Record<string, string>) => scanProject(project(files));
const git = (dir: string, ...args: string[]) =>
  execFileSync("git", args, { cwd: dir, stdio: "ignore" });
const gitRepo = (files: Record<string, string>, commit: string[]) => {
  const dir = project(files);
  git(dir, "init", "-q");
  git(dir, "-c", "user.email=t@example.com", "-c", "user.name=t", "add", "--", ...commit);
  return dir;
};

describe("file scanning", () => {
  it("skips node_modules, build output, big files; lists what it read", () => {
    const ctx = scan({
      "src/a.js": "x",
      "node_modules/lib/index.js": "eval(x)",
      "dist/out.js": "eval(x)",
      "coverage/x.js": "eval(x)",
      "big.js": "x".repeat(1024 * 1024 + 1),
      "notes.txt": "eval(x)",
    });
    expect(ctx.files.map((f) => f.path)).toEqual(["src/a.js"]);
  });
});

describe(".env files", () => {
  const deps = realDeps();
  it("flags a committed .env as critical (but not .env.example)", async () => {
    const dir = gitRepo({ ".env": "A=1", ".env.example": "A=", "a.js": "" }, [
      ".env",
      ".env.example",
    ]);
    const result = await checkEnvFiles(scanProject(dir), deps);
    expect(result.findings).toMatchObject([
      { id: "env-committed", severity: "critical", location: ".env" },
    ]);
  });

  it("flags a .env git would commit (not ignored) as high", async () => {
    const dir = gitRepo({ ".env.local": "A=1", "a.js": "" }, ["a.js"]);
    expect(ids(await checkEnvFiles(scanProject(dir), deps))).toEqual(["env-not-ignored"]);
  });

  it("is quiet when .env is ignored", async () => {
    const dir = gitRepo({ ".env": "A=1", ".gitignore": ".env\n" }, [".gitignore"]);
    expect(ids(await checkEnvFiles(scanProject(dir), deps))).toEqual([]);
  });

  it("reads .gitignore itself outside a git repo, and warns early when .env isn't listed", async () => {
    expect(ids(await checkEnvFiles(scan({ ".env": "A=1" }), deps))).toEqual(["env-not-ignored"]);
    expect(
      ids(await checkEnvFiles(scan({ ".env": "A=1", ".gitignore": "/.env\n" }), deps)),
    ).toEqual([]);
    expect(await checkEnvFiles(scan({ "a.js": "" }), deps)).toMatchObject({
      findings: [{ id: "env-not-in-gitignore", severity: "low" }],
    });
  });
});

describe("hardcoded secrets", () => {
  it("finds key-named secrets such as cryptoKey (NodeGoat trial), not lookalikes or paths", () => {
    const value = FAKE.generic;
    const flagged = [
      `const cryptoKey = "${value}";`,
      `module.exports = { encryptionKey: "${value}" };`,
      `signing_key: "${value}"`,
      `const SESSION_KEY = '${value}';`,
      `cookieKey: "${value}",`,
      `hmacKey = "${value}"`,
      // Base64 may start with "/": still a secret, not a path (review finding).
      `sessionSecret: "/k3J9xQwZp7Lm2Vn8Rt4Yb6=="`,
    ];
    const clean = [
      `const keyboardLayout = "${value}";`,
      `const monkey = "${value}";`,
      `privateKeyPath: "./keys/server.pem",`,
      `const cryptoKey = "/etc/app/crypto.key";`,
      `cryptoKeyName: "change-me-please",`,
    ];
    const files: Record<string, string> = Object.fromEntries([
      ...flagged.map((line, i): [string, string] => [`f${String(i)}.js`, line]),
      ...clean.map((line, i): [string, string] => [`c${String(i)}.js`, line]),
    ]);
    const result = checkSecrets(scan(files));
    expect(result.findings.map((f) => f.location).sort()).toEqual(
      flagged.map((_, i) => `f${String(i)}.js:1`).sort(),
    );
    expect(JSON.stringify(result)).not.toContain(value);
  });

  it("finds known key formats and secret-looking assignments without printing them", () => {
    const result = checkSecrets(
      scan({
        "src/config.js": [
          `const aws = "${FAKE.aws}";`,
          `const stripe = '${FAKE.stripe}';`,
          `export const gh = "${FAKE.github}";`,
          `const slack = "${FAKE.slack}";`,
          `const jwtSecret = "${FAKE.generic}";`,
        ].join("\n"),
        "keys/id.ts": `export const key = \`${FAKE.pem}\nabc\`;`,
        "settings.json": JSON.stringify({ apiKey: FAKE.generic }),
      }),
    );
    expect(result.findings.map((f) => `${f.severity} ${f.location ?? ""}`)).toEqual([
      "critical keys/id.ts:1",
      "high settings.json:1",
      "critical src/config.js:1",
      "critical src/config.js:2",
      "critical src/config.js:3",
      "critical src/config.js:4",
      "high src/config.js:5",
    ]);
    const text = JSON.stringify(result);
    for (const value of Object.values(FAKE)) expect(text).not.toContain(value);
  });

  it("ignores placeholders, env lookups, short values and .env files", () => {
    const result = checkSecrets(
      scan({
        "a.js": [
          `const password = process.env.DB_PASSWORD;`,
          `const token = "changeme-please-now";`,
          `const secret = \`\${prefix}-and-more-text\`;`,
          `const apiKey = "short";`,
          `const passwordField = "your-password-here";`,
          `const sessionSecret = "<put a secret here>";`,
        ].join("\n"),
        ".env": `JWT_SECRET=${FAKE.generic}`,
      }),
    );
    expect(result.findings).toEqual([]);
  });
});

describe("missing protections", () => {
  it("lists each missing protection in an Express app", () => {
    const result = checkProtections(
      scan({ "package.json": pkg({ dependencies: { express: "5" } }), "app.js": "" }),
    );
    expect(result.findings.map((f) => [f.id, f.severity])).toEqual([
      ["missing-security-headers", "high"],
      ["missing-rate-limit", "medium"],
      ["missing-csrf", "high"],
    ]);
  });

  it("counts websec-kit, or the separate packages, as protection", () => {
    const viaKit = scan({
      "package.json": pkg({ dependencies: { express: "5" } }),
      "app.js": 'import { websec } from "websec-kit";\napp.use(websec(config));',
    });
    expect(checkProtections(viaKit).findings).toEqual([]);
    const separate = scan({
      "package.json": pkg({
        dependencies: { express: "5", helmet: "8", "express-rate-limit": "8", "csrf-csrf": "4" },
      }),
      "app.js": [
        'import helmet from "helmet";',
        'const { rateLimit } = require("express-rate-limit");',
        'import { doubleCsrf } from "csrf-csrf/dist/index.js";',
      ].join("\n"),
    });
    expect(checkProtections(separate).findings).toEqual([]);
  });

  it("needs the package imported (and websec() mounted), not just installed", () => {
    const installedOnly = scan({
      "package.json": pkg({
        dependencies: { express: "5", "websec-kit": "0", helmet: "8", "csrf-csrf": "4" },
      }),
      "app.js": 'import express from "express";',
    });
    expect(ids(checkProtections(installedOnly))).toEqual([
      "missing-security-headers",
      "missing-rate-limit",
      "missing-csrf",
    ]);
    const importedNotMounted = scan({
      "package.json": pkg({ dependencies: { express: "5", "websec-kit": "0" } }),
      "app.js": 'import { websec } from "websec-kit";',
    });
    expect(ids(checkProtections(importedNotMounted))).toHaveLength(3);
    const protect = scan({
      "package.json": pkg({ dependencies: { express: "5" } }),
      "app.js": 'const { websec } = require("websec-kit");\nwebsec.protect(app);',
    });
    expect(ids(checkProtections(protect))).toEqual([]);
  });

  it("is skipped outside Express projects", () => {
    expect(checkProtections(scan({ "package.json": pkg() }))).toMatchObject({
      findings: [],
      skipped: [{ id: "protections" }],
    });
  });
});

describe("dependency vulnerabilities (npm audit)", () => {
  const report = (counts: Record<string, number>) =>
    JSON.stringify({
      metadata: {
        vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0, ...counts },
      },
    });

  it("summarises npm audit --json by severity", async () => {
    const deps = fakeDeps({
      onRun: () => ({
        code: 1,
        stdout: report({ critical: 1, high: 2, moderate: 3, low: 4 }),
        stderr: "",
      }),
    });
    const result = await checkDependencies(scan({ "package-lock.json": "{}" }), deps);
    expect(result.findings.map((f) => [f.id, f.severity, f.title])).toEqual([
      ["dependencies-critical", "critical", "1 critical vulnerability in dependencies"],
      ["dependencies-high", "high", "2 high vulnerabilities in dependencies"],
      ["dependencies-moderate", "medium", "3 moderate vulnerabilities in dependencies"],
      ["dependencies-low", "low", "4 low vulnerabilities in dependencies"],
    ]);
    expect(deps.calls[0]).toMatchObject({ cmd: "npm", args: ["audit", "--json"] });
  });

  it("is skipped without a package-lock.json, or when npm audit fails", async () => {
    const none = await checkDependencies(scan({ "a.js": "" }), fakeDeps());
    expect(none.skipped[0]?.reason).toMatch(/package-lock\.json/);
    const offline = await checkDependencies(
      scan({ "package-lock.json": "{}" }),
      fakeDeps({ onRun: () => ({ code: 1, stdout: "", stderr: "ENOTFOUND" }) }),
    );
    expect(offline.skipped[0]?.reason).toMatch(/could not run/);
    const clean = await checkDependencies(
      scan({ "package-lock.json": "{}" }),
      fakeDeps({ onRun: () => ({ code: 0, stdout: report({}), stderr: "" }) }),
    );
    expect(clean).toEqual({ findings: [], skipped: [] });
  });
});

describe("NODE_ENV", () => {
  it("wants NODE_ENV=production set somewhere for deployment", () => {
    expect(
      ids(checkNodeEnv(scan({ "package.json": pkg({ scripts: { start: "node app.js" } }) }))),
    ).toEqual(["node-env-not-production"]);
    for (const files of [
      { "package.json": pkg({ scripts: { start: "NODE_ENV=production node app.js" } }) },
      { "package.json": pkg(), Dockerfile: "FROM node:22\nENV NODE_ENV=production\n" },
      { "package.json": pkg(), "docker-compose.yml": "environment:\n  NODE_ENV: production\n" },
    ]) {
      expect(ids(checkNodeEnv(scan(files)))).toEqual([]);
    }
    // A template sets nothing where the app runs.
    expect(
      ids(checkNodeEnv(scan({ "package.json": pkg(), ".env.example": "NODE_ENV=production\n" }))),
    ).toEqual(["node-env-not-production"]);
  });

  it("finds NODE_ENV=production in app.json, a Procfile and real .env files (NodeGoat trial)", () => {
    const appJson = JSON.stringify({
      env: { NODE_ENV: { description: "runtime mode", value: "production" } },
    });
    for (const files of [
      { "package.json": pkg(), "app.json": appJson },
      { "package.json": pkg(), "app.json": JSON.stringify({ env: { NODE_ENV: "production" } }) },
      { "package.json": pkg(), Procfile: "web: NODE_ENV=production node server.js\n" },
      { "package.json": pkg(), ".env": "PORT=3000\nNODE_ENV=production\n" },
      { "package.json": pkg(), ".env.production": 'NODE_ENV="production"\n' },
      { "package.json": pkg(), ".env": "NODE_ENV=production # deployed\n" },
    ]) {
      expect(ids(checkNodeEnv(scan(files)))).toEqual([]);
    }
    for (const files of [
      {
        "package.json": pkg(),
        "app.json": JSON.stringify({ env: { NODE_ENV: { value: "development" } } }),
      },
      { "package.json": pkg(), "app.json": "{ not json" },
      { "package.json": pkg(), ".env": "# NODE_ENV=production\nNODE_ENV=development\n" },
      { "package.json": pkg(), ".env.local": "NODE_ENV=production\n" },
      { "package.json": pkg(), ".env.test": "NODE_ENV=production\n" },
      { "package.json": pkg(), ".env.development": "NODE_ENV=production\n" },
      {
        "package.json": pkg(),
        "config/app.json": JSON.stringify({ env: { NODE_ENV: "production" } }),
      },
    ]) {
      expect(ids(checkNodeEnv(scan(files)))).toEqual(["node-env-not-production"]);
    }
  });

  it("flags code that forces development mode", () => {
    const result = checkNodeEnv(
      scan({
        Dockerfile: "ENV NODE_ENV=production",
        "app.js": 'app.set("env", "development");\nprocess.env.NODE_ENV = "development";\n',
      }),
    );
    expect(result.findings.map((f) => [f.id, f.location])).toEqual([
      ["node-env-hardcoded", "app.js:1"],
      ["node-env-hardcoded", "app.js:2"],
    ]);
  });
});

describe("eval", () => {
  it("finds eval, new Function and string timers, not comments or lookalikes", () => {
    const result = checkEval(
      scan({
        "a.js": [
          "eval(input);",
          "const f = new Function('a', body);",
          'setTimeout("doIt()", 10);',
          "// eval(x) in a comment",
          "evaluate(x); medieval(y); setTimeout(fn, 10);",
        ].join("\n"),
      }),
    );
    expect(result.findings.map((f) => f.location)).toEqual(["a.js:1", "a.js:2", "a.js:3"]);
    expect(result.findings[0]?.severity).toBe("high");
  });
});

describe("string-built SQL", () => {
  it("warns about SQL built from template literals or concatenation", () => {
    const result = checkSqlStrings(
      scan({
        "db.js": [
          "db.all(`SELECT * FROM users WHERE name = '${req.query.name}'`);",
          'const q = "DELETE FROM posts WHERE id = " + req.params.id;',
          "db.all('SELECT * FROM users WHERE name = ?', [name]);",
          "log(`selected ${n} items`);",
        ].join("\n"),
      }),
    );
    expect(result.findings.map((f) => [f.id, f.severity, f.location])).toEqual([
      ["sql-string-building", "medium", "db.js:1"],
      ["sql-string-building", "medium", "db.js:2"],
    ]);
  });
});
