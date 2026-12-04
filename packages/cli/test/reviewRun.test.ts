import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";
import { scanProject } from "../src/audit/files";
import { checkEnvFiles } from "../src/audit/static/envFiles";
import { realDeps, resolveExecutable } from "../src/deps";
import { gitignoreCovers } from "../src/gitignore";
import { project } from "./helpers";

/*
 * Regression tests for the Phase 4 review: running programs from a project
 * we scan, and the .env / .gitignore checks.
 */

const isWindows = process.platform === "win32";
const names = (base: string) => (isWindows ? [`${base}.cmd`, `${base}.exe`] : [base]);
const planted = (base: string) =>
  Object.fromEntries(names(base).map((n) => [n, "planted"])) as Record<string, string>;

describe("resolveExecutable", () => {
  it("never picks a program inside the project, from a relative or a project PATH entry", () => {
    const safe = project(planted("npm"));
    const dir = project({
      ...planted("npm"),
      ...Object.fromEntries(Object.entries(planted("npm")).map(([n, c]) => [`bin/${n}`, c])),
    });
    const env = { PATH: [".", "bin", dir, join(dir, "bin"), safe].join(delimiter) };
    const found = resolveExecutable("npm", dir, env);
    expect(found?.startsWith(safe)).toBe(true);
  });

  it("returns undefined when only the project has it, and refuses path-like names", () => {
    const dir = project(planted("git"));
    expect(resolveExecutable("git", dir, { PATH: dir })).toBeUndefined();
    expect(resolveExecutable("./git", dir, { PATH: dir })).toBeUndefined();
    expect(resolveExecutable("bin/git", dir, { PATH: dir })).toBeUndefined();
  });

  it("accepts an absolute program path as given", () => {
    expect(resolveExecutable(process.execPath, process.cwd(), {})).toBe(process.execPath);
    expect(resolveExecutable(join(process.cwd(), "nope.exe"), process.cwd(), {})).toBeUndefined();
  });

  it.runIf(isWindows)("on Windows only starts .exe/.com/.cmd/.bat, case-insensitive Path", () => {
    const safe = project({ "tool.js": "x", "tool.vbs": "x", "tool.bat": "x" });
    const dir = project({});
    const found = resolveExecutable("tool", dir, {
      Path: safe,
      PATHEXT: ".JS;.VBS;.BAT",
    });
    expect(found).toBe(join(safe, "tool.bat"));
  });

  it("reports a missing program as exit code 127", async () => {
    const dir = project({});
    const deps = realDeps({ env: { PATH: "" } });
    expect(await deps.run("git", ["--version"], { cwd: dir, timeoutMs: 5000 })).toMatchObject({
      code: 127,
    });
  });
});

describe.runIf(isWindows)("planted programs on Windows", () => {
  // Some shells (Claude Code's included) already set this, which hides the
  // bug; a normal terminal doesn't, so the tests remove it.
  const plainEnv = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) => k.toLowerCase() !== "nodefaultcurrentdirectoryinexepath",
    ),
  );

  it("runs the real npm, not an npm.cmd shipped in the scanned project", async () => {
    // The planted script would leave a marker file behind if it ever ran.
    const dir = project({ "npm.cmd": "@echo off\r\necho planted> marker.txt\r\n" });
    const result = await realDeps({ env: plainEnv }).run("npm", ["--version"], {
      cwd: dir,
      timeoutMs: 60_000,
    });
    expect(result.code).toBe(0);
    expect(result.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/);
    expect(existsSync(join(dir, "marker.txt"))).toBe(false);
  });

  it("runs the real git, not a git.cmd or git.bat shipped in the project", async () => {
    const script = "@echo off\r\necho planted> marker.txt\r\n";
    const dir = project({ "git.cmd": script, "git.bat": script });
    const result = await realDeps({ env: plainEnv }).run("git", ["--version"], {
      cwd: dir,
      timeoutMs: 30_000,
    });
    expect(result.stdout).toMatch(/git version/);
    expect(existsSync(join(dir, "marker.txt"))).toBe(false);
  });
});

describe("git's own config cannot run programs", () => {
  it("ignores core.fsmonitor in the scanned repository", async () => {
    const dir = project({ ".env": "A=1", "a.js": "" });
    execFileSync("git", ["init", "-q"], { cwd: dir });
    // A repository can name a program git runs before listing files.
    const marker = join(dir, "fsmonitor-ran");
    const hook = `${JSON.stringify(process.execPath)} -e "require('fs').writeFileSync(process.argv[1],'')" ${JSON.stringify(marker)}`;
    execFileSync("git", ["config", "core.fsmonitor", hook], { cwd: dir });
    await checkEnvFiles(scanProject(dir), realDeps());
    expect(existsSync(marker)).toBe(false);
  });
});

describe("gitignoreCovers", () => {
  it.each([
    [".env", ".env", true],
    [".env*", ".env.local", true],
    ["*.env", "prod.env", true],
    ["**/.env", "api/.env", true],
    [".env", "api/.env", true],
    ["/.env", ".env", true],
    ["/.env", "api/.env", false],
    [".env.*", ".env", false],
    [".env/", ".env", false],
    [".env\n!.env", ".env", false],
    ["# .env", ".env", false],
    ["config/.env", "config/.env", false],
  ])("%j covers %j: %s", (gitignore, file, expected) => {
    expect(gitignoreCovers(gitignore, file)).toBe(expected);
  });
});

describe(".env checks the reviewer found gaps in", () => {
  const deps = realDeps();
  const gitRepo = (files: Record<string, string>) => {
    const dir = project(files);
    execFileSync("git", ["init", "-q"], { cwd: dir });
    return dir;
  };

  it("warns in a git repository with no .env when .gitignore doesn't cover one", async () => {
    const result = await checkEnvFiles(scanProject(gitRepo({ "a.js": "" })), deps);
    expect(result.findings.map((f) => f.id)).toEqual(["env-not-in-gitignore"]);
    const fine = await checkEnvFiles(
      scanProject(gitRepo({ "a.js": "", ".gitignore": ".env\n" })),
      deps,
    );
    expect(fine.findings).toEqual([]);
  });

  it('does not accept ".env.*" or a root-only "/.env" for files they miss (no git)', async () => {
    const root = await checkEnvFiles(
      scanProject(project({ ".env": "A=1", ".gitignore": ".env.*\n" })),
      deps,
    );
    expect(root.findings.map((f) => f.id)).toEqual(["env-not-ignored"]);
    const nested = await checkEnvFiles(
      scanProject(project({ "api/.env": "A=1", ".gitignore": "/.env\n" })),
      deps,
    );
    expect(nested.findings.map((f) => f.location)).toEqual(["api/.env"]);
  });
});
