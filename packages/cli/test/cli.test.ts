import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/cli";
import { VERSION } from "../src/version";
import { fakeDeps, printed } from "./helpers";

describe("websec command line", () => {
  it("prints its version", async () => {
    const deps = fakeDeps();
    expect(await runCli(["--version"], deps)).toBe(0);
    expect(printed(deps).trim()).toBe(VERSION);
  });

  it("lists both commands in --help", async () => {
    const deps = fakeDeps();
    expect(await runCli(["--help"], deps)).toBe(0);
    expect(printed(deps)).toMatch(/init/);
    expect(printed(deps)).toMatch(/audit/);
  });

  it("exits 2 on unknown commands and options", async () => {
    const unknown = fakeDeps();
    expect(await runCli(["deploy"], unknown)).toBe(2);
    expect(unknown.stderr.join("")).toMatch(/unknown command/i);
    expect(await runCli(["audit", "--nope"], fakeDeps())).toBe(2);
  });

  it("rejects a --fail-under that isn't a number from 0 to 100", async () => {
    for (const value of ["abc", "101", "-1"]) {
      const deps = fakeDeps();
      expect(await runCli(["audit", "--fail-under", value], deps)).toBe(2);
      expect(deps.stderr.join("")).toMatch(/fail-under/);
    }
  });
});

describe("lockstep versions", () => {
  const packagesDir = fileURLToPath(new URL("../..", import.meta.url));
  const manifests = readdirSync(packagesDir).map(
    (name) =>
      JSON.parse(readFileSync(join(packagesDir, name, "package.json"), "utf8")) as {
        name: string;
        version: string;
        dependencies?: Record<string, string>;
      },
  );

  it("gives every package the same version, and the CLI reports it", () => {
    expect(new Set(manifests.map((m) => m.version))).toEqual(new Set([VERSION]));
  });

  it("pins internal dependencies to exactly that version", () => {
    const names = new Set(manifests.map((m) => m.name));
    for (const manifest of manifests) {
      for (const [dep, range] of Object.entries(manifest.dependencies ?? {})) {
        if (names.has(dep))
          expect(`${manifest.name} -> ${dep}@${range}`).toBe(
            `${manifest.name} -> ${dep}@${VERSION}`,
          );
      }
    }
  });
});
