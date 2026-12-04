import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { resolveConfig, type WebsecUserConfig } from "@websec-kit/core";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/cli";
import { detectProject } from "../src/init/detect";
import { VERSION } from "../src/version";
import { fakeDeps, pkg, printed, project } from "./helpers";

const EXPRESS_APP = `import express from "express";

const app = express();
app.get("/", (_req, res) => res.send("hi"));
app.listen(3000);
`;

const esmProject = (extra: Record<string, string> = {}) =>
  project({
    "package.json": pkg({
      type: "module",
      main: "src/app.js",
      dependencies: { express: "^5.0.0" },
    }),
    "src/app.js": EXPRESS_APP,
    ...extra,
  });

const read = (dir: string, file: string) => readFileSync(join(dir, file), "utf8");
const init = (dir: string, args: string[] = [], options: Parameters<typeof fakeDeps>[0] = {}) => {
  const deps = fakeDeps({ cwd: dir, ...options });
  return runCli(["init", ...args], deps).then((code) => ({ code, deps }));
};

describe("websec init: detection", () => {
  it("needs a package.json", async () => {
    const { code, deps } = await init(project({}));
    expect(code).toBe(2);
    expect(deps.stderr.join("")).toMatch(/No package\.json/);
  });

  it("detects Express, TypeScript, module type, package manager and entry", () => {
    const ts = detectProject(
      project({
        "package.json": pkg({
          dependencies: { express: "5" },
          devDependencies: { typescript: "6" },
        }),
        "pnpm-lock.yaml": "",
        "src/server.ts": EXPRESS_APP,
      }),
    );
    expect(ts).toMatchObject({
      usesExpress: true,
      typescript: true,
      packageManager: "pnpm",
      entry: "src/server.ts",
      hasWebsecKit: false,
    });
    const cjs = detectProject(
      project({
        "package.json": pkg({ main: "index.js", dependencies: { "websec-kit": "0.0.0" } }),
        "yarn.lock": "",
        "index.js": "",
      }),
    );
    expect(cjs).toMatchObject({
      usesExpress: false,
      typescript: false,
      module: "cjs",
      packageManager: "yarn",
      entry: "index.js",
      hasWebsecKit: true,
    });
    expect(detectProject(project({ "package.json": pkg(), "bun.lockb": "" }))).toMatchObject({
      packageManager: "bun",
      entry: undefined,
    });
    expect(
      detectProject(project({ "package.json": pkg(), "tsconfig.json": "{}" })).typescript,
    ).toBe(true);
  });

  it("warns when Express isn't a dependency", async () => {
    const { code, deps } = await init(project({ "package.json": pkg() }), ["--no-install"]);
    expect(code).toBe(0);
    expect(printed(deps)).toMatch(/Express was not found/);
  });
});

describe("websec init: installing websec-kit", () => {
  it("asks first, showing the exact command and the not-published warning", async () => {
    const dir = esmProject();
    const { deps } = await init(dir, [], { answers: [false] });
    expect(deps.questions[0]).toContain(`npm install --save-exact websec-kit@${VERSION}`);
    expect(deps.questions[0]).toMatch(/not published/);
    expect(deps.calls).toEqual([]);
  });

  it("runs the exact lockstep version with the project's package manager", async () => {
    const dir = esmProject({ "pnpm-lock.yaml": "" });
    const { code, deps } = await init(dir, [], { answers: [true] });
    expect(code).toBe(0);
    expect(deps.calls[0]).toMatchObject({
      cmd: "pnpm",
      args: ["add", "--save-exact", `websec-kit@${VERSION}`],
      options: { cwd: dir },
    });
  });

  it("installs without asking with --yes, and reports a failed install", async () => {
    const dir = esmProject();
    const { code, deps } = await init(dir, ["--yes"], {
      onRun: () => ({ code: 1, stdout: "", stderr: "E404 Not Found" }),
    });
    expect(deps.questions).toEqual([]);
    expect(deps.calls).toHaveLength(1);
    expect(code).toBe(2);
    expect(deps.stderr.join("")).toMatch(/install failed/);
    // The files are still created.
    expect(existsSync(join(dir, "security.config.js"))).toBe(true);
  });

  it("skips the install with --no-install or when websec-kit is already there", async () => {
    const skipped = await init(esmProject(), ["--no-install", "--yes"]);
    expect(skipped.deps.calls).toEqual([]);
    expect(printed(skipped.deps)).toContain(`npm install --save-exact websec-kit@${VERSION}`);
    const present = await init(
      project({ "package.json": pkg({ dependencies: { express: "5", "websec-kit": VERSION } }) }),
      ["--yes"],
    );
    expect(present.deps.calls).toEqual([]);
  });
});

describe("websec init: files", () => {
  it("creates security.config.js, .env.example and a .gitignore with .env", async () => {
    const dir = esmProject();
    const { code, deps } = await init(dir, ["--no-install", "--yes"]);
    expect(code).toBe(0);
    expect(read(dir, "security.config.js")).toMatch(/export default/);
    const env = read(dir, ".env.example");
    for (const name of ["SESSION_SECRET=", "CSRF_SECRET=", "JWT_SECRET=", "NODE_ENV=production"]) {
      expect(env).toContain(name);
    }
    expect(env).toContain("randomBytes(32)");
    expect(read(dir, ".gitignore")).toMatch(/^\.env$/m);
    expect(printed(deps)).toMatch(/created\s+security\.config\.js/);
  });

  it("never overwrites an existing file without a yes, and never with --yes", async () => {
    const original = "// my config\n";
    const asked = esmProject({ "security.config.js": original, ".env.example": "X=1\n" });
    const no = await init(asked, ["--no-install"], { answers: [false, false] });
    expect(no.deps.questions.join("\n")).toMatch(/security\.config\.js already exists/);
    expect(read(asked, "security.config.js")).toBe(original);
    expect(read(asked, ".env.example")).toBe("X=1\n");

    await init(asked, ["--no-install"], { answers: [true, false] });
    expect(read(asked, "security.config.js")).not.toBe(original);

    const auto = esmProject({ "security.config.js": original });
    const yes = await init(auto, ["--no-install", "--yes"]);
    expect(read(auto, "security.config.js")).toBe(original);
    expect(printed(yes.deps)).toMatch(/kept\s+security\.config\.js/);
  });

  it("adds .env to an existing .gitignore only when asked, and only if missing", async () => {
    const dir = esmProject({ ".gitignore": "node_modules\n" });
    await init(dir, ["--no-install"], { answers: [true] });
    expect(read(dir, ".gitignore")).toBe(
      "node_modules\n\n# Local secrets (added by websec init)\n.env\n",
    );

    const auto = esmProject({ ".gitignore": "node_modules" });
    const yes = await init(auto, ["--no-install", "--yes"]);
    expect(read(auto, ".gitignore")).toBe("node_modules");
    expect(printed(yes.deps)).toMatch(/Add "\.env" to \.gitignore/);

    for (const already of [".env\n", "/.env\n", ".env*\n", "*.env\n"]) {
      const covered = esmProject({ ".gitignore": already });
      const { deps } = await init(covered, ["--no-install"]);
      expect(read(covered, ".gitignore")).toBe(already);
      expect(deps.questions.some((q) => q.includes(".gitignore"))).toBe(false);
    }
  });

  it("uses CommonJS for CommonJS projects and TypeScript for TS projects", async () => {
    const cjs = project({ "package.json": pkg({ dependencies: { express: "5" } }) });
    await init(cjs, ["--no-install", "--yes"]);
    expect(read(cjs, "security.config.js")).toMatch(/module\.exports =/);

    const ts = project({
      "package.json": pkg({ type: "module", dependencies: { express: "5" } }),
      "tsconfig.json": "{}",
    });
    await init(ts, ["--no-install", "--yes"]);
    const tsConfig = read(ts, "security.config.ts");
    expect(tsConfig).toMatch(/satisfies WebsecUserConfig/);
    // The type is exported by websec-kit itself (no Parameters<typeof websec> workaround).
    expect(tsConfig).toContain('import type { WebsecUserConfig } from "websec-kit";');
    expect(tsConfig).not.toContain("Parameters<");
    expect(existsSync(join(ts, "security.config.js"))).toBe(false);
  });
});

describe("websec init: the generated config is exactly the defaults", () => {
  const env = {
    NODE_ENV: "test",
    SESSION_SECRET: "s".repeat(40),
    CSRF_SECRET: "c".repeat(40),
    JWT_SECRET: "j".repeat(40),
  };
  const resolved = (config: WebsecUserConfig) =>
    resolveConfig(config, { env, warn: () => undefined });

  it.each([
    ["ESM", { type: "module" }, "security.config.js"],
    ["CommonJS", {}, "security.config.js"],
    ["TypeScript", { type: "module", devDependencies: { typescript: "6" } }, "security.config.ts"],
  ])("%s", async (_label, extra, file) => {
    const dir = project({ "package.json": pkg({ dependencies: { express: "5" }, ...extra }) });
    await init(dir, ["--no-install", "--yes"]);
    const path = join(dir, file);
    let loaded: WebsecUserConfig;
    if (_label === "CommonJS") {
      // A .js file in a package without "type": "module" is CommonJS.
      loaded = createRequire(path)(path) as WebsecUserConfig;
    } else {
      // The TS template only adds a type import and `satisfies`; vitest strips them.
      const module = (await import(pathToFileURL(path).href)) as { default: WebsecUserConfig };
      loaded = module.default;
    }
    expect(resolved(loaded)).toEqual(resolved({}));
  });
});

describe("websec init: adding websec to the app", () => {
  it("prints the snippet and, after a yes, inserts it into the entry file", async () => {
    const dir = esmProject();
    const { deps } = await init(dir, ["--no-install"], { answers: [true, true] });
    expect(printed(deps)).toContain('import { websec } from "websec-kit";');
    const source = read(dir, "src/app.js");
    expect(
      source.startsWith(
        'import { websec } from "websec-kit";\nimport securityConfig from "../security.config.js";\n',
      ),
    ).toBe(true);
    expect(source).toContain("const app = express();\napp.use(websec(securityConfig));\n");
  });

  it("leaves the entry file alone without a yes, with --yes, or when unsure where to add it", async () => {
    const declined = esmProject();
    await init(declined, ["--no-install"], { answers: [false] });
    expect(read(declined, "src/app.js")).toBe(EXPRESS_APP);

    const auto = esmProject();
    await init(auto, ["--no-install", "--yes"]);
    expect(read(auto, "src/app.js")).toBe(EXPRESS_APP);

    const odd = esmProject({
      "src/app.js": "import express from 'express';\nexport const make = () => express();\n",
    });
    const { deps } = await init(odd, ["--no-install"], { answers: [true, true] });
    expect(deps.questions.some((q) => q.includes("src/app.js"))).toBe(false);
    expect(printed(deps)).toMatch(/add these lines yourself/i);

    const done = esmProject({
      "src/app.js": `import { websec } from "websec-kit";\n${EXPRESS_APP}`,
    });
    const already = await init(done, ["--no-install"], { answers: [true, true] });
    expect(already.deps.questions.some((q) => q.includes("src/app.js"))).toBe(false);
  });

  it("uses require() in a CommonJS entry and keeps the app variable's name", async () => {
    const dir = project({
      "package.json": pkg({ main: "server.js", dependencies: { express: "5" } }),
      "server.js":
        '"use strict";\nconst express = require("express");\n  const server = express()\nserver.listen(1);\n',
    });
    await init(dir, ["--no-install"], { answers: [true, true] });
    const source = read(dir, "server.js");
    expect(
      source.startsWith(
        '"use strict";\nconst { websec } = require("websec-kit");\nconst securityConfig = require("./security.config.js");\n',
      ),
    ).toBe(true);
    expect(source).toContain("  const server = express()\n  server.use(websec(securityConfig));\n");
  });
});
