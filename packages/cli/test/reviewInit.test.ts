import { existsSync, readFileSync, symlinkSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, join } from "node:path";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/cli";
import { detectProject } from "../src/init/detect";
import { fakeDeps, pkg, project } from "./helpers";

/*
 * Regression tests for the Phase 4 review of `websec init` and `--url`.
 */

const init = (dir: string, args: string[] = [], answers: boolean[] = []) => {
  const deps = fakeDeps({ cwd: dir, answers });
  return runCli(["init", "--no-install", ...args], deps).then((code) => ({ code, deps }));
};
const out = (deps: ReturnType<typeof fakeDeps>) => deps.stdout.join("");

describe("init never writes through a symlink or outside the project", () => {
  it("leaves a dangling security.config.js link (and its target) alone", async () => {
    const outside = project({});
    const target = join(outside, "victim.js");
    const dir = project({ "package.json": pkg({ dependencies: { express: "5.0.0" } }) });
    symlinkSync(target, join(dir, "security.config.js"), "file");
    const { code, deps } = await init(dir, ["--yes"]);
    expect(code).toBe(0);
    expect(existsSync(target)).toBe(false);
    expect(out(deps)).toMatch(/kept {5}security\.config\.js \(it is a symlink/);
  });

  it("does not append to a .gitignore that links elsewhere", async () => {
    const outside = project({ "shared-ignore": "node_modules\n" });
    const dir = project({ "package.json": pkg() });
    symlinkSync(join(outside, "shared-ignore"), join(dir, ".gitignore"), "file");
    await init(dir, [], [true, true, true]);
    expect(readFileSync(join(outside, "shared-ignore"), "utf8")).toBe("node_modules\n");
  });

  it('ignores a "main" outside the project, or one that is a symlink', () => {
    const outside = project({ "app.js": "const app = express();\n" });
    const dir = project({
      "package.json": pkg({ main: `../${basename(outside)}/app.js` }),
    });
    expect(detectProject(dir).entry).toBeUndefined();

    const linked = project({ "package.json": pkg({ main: "server.js" }) });
    symlinkSync(join(outside, "app.js"), join(linked, "server.js"), "file");
    expect(detectProject(linked).entry).toBeUndefined();
  });

  it("never edits an entry file that resolves outside the project", async () => {
    const outside = project({
      "app.js": "const express = require('express');\nconst app = express();\n",
    });
    const dir = project({ "package.json": pkg({ main: "server.js" }) });
    symlinkSync(join(outside, "app.js"), join(dir, "server.js"), "file");
    await init(dir, [], [true, true, true, true]);
    expect(readFileSync(join(outside, "app.js"), "utf8")).not.toContain("websec");
  });
});

describe("init in an ES-module project with a .cjs entry", () => {
  it("requires the config's default export", async () => {
    const dir = project({
      "package.json": pkg({
        type: "module",
        main: "server.cjs",
        dependencies: { express: "5.0.0" },
      }),
      "server.cjs": 'const express = require("express");\nconst app = express();\n',
    });
    await init(dir, [], [true]);
    const entry = readFileSync(join(dir, "server.cjs"), "utf8");
    expect(entry).toContain('const securityConfig = require("./security.config.js").default;');
    // And that really is the config object (require() of an ES module gives its namespace).
    const required = createRequire(join(dir, "server.cjs"))("./security.config.js") as {
      default: unknown;
    };
    expect(typeof required.default).toBe("object");
  });

  it("keeps a plain require() for CommonJS projects", async () => {
    const dir = project({
      "package.json": pkg({ main: "server.js" }),
      "server.js": 'const express = require("express");\nconst app = express();\n',
    });
    await init(dir, [], [true]);
    expect(readFileSync(join(dir, "server.js"), "utf8")).toContain(
      'const securityConfig = require("./security.config.js");',
    );
  });
});

describe("--url credentials", () => {
  it("refuses a URL with a user name or password, without printing it", async () => {
    const dir = project({ "package.json": pkg() });
    const deps = fakeDeps({ cwd: dir });
    const code = await runCli(
      ["audit", "--url", "https://admin:hunter2-secret@example.com/"],
      deps,
    );
    expect(code).toBe(2);
    const all = deps.stdout.join("") + deps.stderr.join("");
    expect(all).toMatch(/must not contain a user name or password/);
    expect(all).not.toContain("hunter2");
  });
});
