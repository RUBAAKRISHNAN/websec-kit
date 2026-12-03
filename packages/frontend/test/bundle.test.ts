import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/*
 * Checks the BUILT package (dist/), as users get it. `npm run check` builds
 * before testing; if dist is missing, run `npm run build` first.
 */
const root = fileURLToPath(new URL("..", import.meta.url));
const dist = (file: string) => `${root}dist/${file}`;

describe.skipIf(!existsSync(dist("index.js")))("built package", () => {
  it('declares "sideEffects": false so bundlers can drop unused helpers', () => {
    const pkg = JSON.parse(readFileSync(`${root}package.json`, "utf8")) as {
      sideEffects?: unknown;
    };
    expect(pkg.sideEffects).toBe(false);
  });

  it("adds no globals when imported (ESM and CJS)", () => {
    const script = (load: string) => `
      const before = new Set(Object.getOwnPropertyNames(globalThis));
      ${load}
      const added = Object.getOwnPropertyNames(globalThis).filter((k) => !before.has(k));
      process.stdout.write(JSON.stringify(added));
    `;
    const esm = execFileSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        script(`await import(${JSON.stringify(new URL(`file:///${dist("index.js")}`).href)});`),
      ],
      {
        encoding: "utf8",
      },
    );
    const cjs = execFileSync(
      process.execPath,
      ["-e", script(`require(${JSON.stringify(dist("index.cjs"))});`)],
      {
        encoding: "utf8",
      },
    );
    expect(JSON.parse(esm)).toEqual([]);
    expect(JSON.parse(cjs)).toEqual([]);
  });

  it("gives browsers a build that never imports jsdom", () => {
    for (const file of ["browser.js", "browser.cjs"]) {
      const code = readFileSync(dist(file), "utf8");
      expect(code).not.toContain("jsdom");
      expect(code).toContain("dompurify");
    }
    // The Node build imports jsdom (it only creates a window on first use).
    expect(readFileSync(dist("index.js"), "utf8")).toContain("jsdom");
    const pkg = JSON.parse(readFileSync(`${root}package.json`, "utf8")) as {
      exports: Record<string, Record<string, { import: { default: string } }>>;
    };
    expect(pkg.exports["."]?.["node"]?.import.default).toBe("./dist/index.js");
    expect(pkg.exports["."]?.["default"]?.import.default).toBe("./dist/browser.js");
  });

  it("keeps its own code small (dompurify not counted)", () => {
    for (const file of ["index.js", "browser.js"]) {
      const gz = gzipSync(readFileSync(dist(file))).length;
      console.info(`@websec-kit/frontend dist/${file}: ${String(gz)} bytes gzipped`);
      expect(gz).toBeLessThan(8 * 1024);
    }
  });
});
