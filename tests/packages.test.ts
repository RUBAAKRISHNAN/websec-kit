import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { publint } from "publint";
import { formatMessage } from "publint/utils";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PACKAGES, ROOT, packAll, readTarball } from "../scripts/pack-lib.mjs";

/*
 * Checks what `npm publish` WOULD upload, without publishing anything:
 * each package is packed into a temp folder with `npm pack`, and the .tgz
 * is read back.
 *
 * - Only package.json, README.md, LICENSE and dist/ are shipped: no tests,
 *   sources, examples, .env files or source maps.
 * - The metadata is complete (repository, bugs, homepage, exports with
 *   types first, engines, publishConfig with provenance...).
 * - Privacy: no file contains this machine's absolute paths, home folder,
 *   OS user name or any Windows drive path.
 * - publint (bluwy) and arethetypeswrong (Andrew Branch) find no problems.
 *
 * Runs on the BUILT packages: `npm run check` builds before it tests.
 */

/** The GitHub repository every package points at. */
const REPO = "RUBAAKRISHNAN/websec-kit";
const LIBRARIES = new Set(["core", "express", "frontend"]);

interface Manifest {
  name: string;
  version: string;
  description?: string;
  keywords?: string[];
  license?: string;
  author?: string;
  repository?: { type?: string; url?: string; directory?: string };
  bugs?: { url?: string };
  homepage?: string;
  files?: string[];
  exports?: Record<string, unknown>;
  main?: string;
  module?: string;
  types?: string;
  bin?: Record<string, string>;
  engines?: { node?: string };
  sideEffects?: boolean;
  publishConfig?: { access?: string; provenance?: boolean };
}

const packed = new Map<string, { file: string; files: Map<string, Buffer>; manifest: Manifest }>();
let tempDir = "";

beforeAll(() => {
  tempDir = mkdtempSync(join(tmpdir(), "websec-pack-"));
  for (const pkg of packAll(tempDir)) {
    const files = readTarball(pkg.file);
    const manifestText = files.get("package/package.json")?.toString("utf8") ?? "{}";
    packed.set(pkg.dir, { file: pkg.file, files, manifest: JSON.parse(manifestText) as Manifest });
  }
}, 120_000);

afterAll(() => {
  if (tempDir !== "") rmSync(tempDir, { recursive: true, force: true });
});

/** Every "types" condition must come before the conditions next to it. */
function typesFirst(node: unknown, path = "exports"): string[] {
  if (typeof node !== "object" || node === null) return [];
  const keys = Object.keys(node);
  const problems: string[] = [];
  if (keys.includes("types") && keys[0] !== "types") problems.push(`${path}: "types" is not first`);
  for (const [key, child] of Object.entries(node)) {
    problems.push(...typesFirst(child, `${path}.${key}`));
  }
  return problems;
}

/** Every string target inside exports ("./dist/index.js"). */
function exportTargets(node: unknown): string[] {
  if (typeof node === "string") return [node];
  if (typeof node !== "object" || node === null) return [];
  return Object.values(node).flatMap(exportTargets);
}

describe.each(PACKAGES)("$name tarball", ({ dir, name }) => {
  const get = (): { files: Map<string, Buffer>; manifest: Manifest; file: string } => {
    const entry = packed.get(dir);
    if (entry === undefined) throw new Error(`${name} was not packed`);
    return entry;
  };

  it("ships only package.json, README.md, LICENSE and dist/", () => {
    const paths = [...get().files.keys()];
    const unexpected = paths.filter(
      (p) =>
        !["package/package.json", "package/README.md", "package/LICENSE"].includes(p) &&
        !p.startsWith("package/dist/"),
    );
    expect(unexpected).toEqual([]);
    expect(paths).toContain("package/README.md");
    expect(paths).toContain("package/LICENSE");
  });

  it("ships no tests, sources, examples, .env files or source maps", () => {
    const bad = [...get().files.keys()].filter(
      (p) =>
        /(^|\/)(test|tests|src|examples)\//.test(p) ||
        /(^|\/)\.env/.test(p) ||
        p.endsWith(".map") ||
        /\.test\.[cm]?[jt]s$/.test(p),
    );
    expect(bad).toEqual([]);
    // Built code must not point at a source map that isn't shipped.
    const mapRefs = [...get().files]
      .filter(([, data]) => data.toString("utf8").includes("sourceMappingURL="))
      .map(([p]) => p);
    expect(mapRefs).toEqual([]);
  });

  it("has complete publishing metadata", () => {
    const m = get().manifest;
    expect(m.name).toBe(name);
    expect(m.description?.length).toBeGreaterThan(20);
    expect(m.keywords?.length).toBeGreaterThan(2);
    expect(m.license).toBe("MIT");
    expect(m.author).toBeTruthy();
    expect(m.repository).toEqual({
      type: "git",
      url: `git+https://github.com/${REPO}.git`,
      directory: `packages/${dir}`,
    });
    expect(m.bugs?.url).toBe(`https://github.com/${REPO}/issues`);
    expect(m.homepage).toBe(`https://github.com/${REPO}/tree/main/packages/${dir}#readme`);
    expect(m.files).toEqual(["dist", "README.md", "LICENSE"]);
    expect(m.engines?.node).toBe("^22.22.2 || >=24.15.0");
    expect(m.publishConfig).toEqual({ access: "public", provenance: true });
  });

  it("points every entry at a shipped file, with types first", () => {
    const { manifest: m, files } = get();
    const shipped = (target: string): boolean =>
      files.has(`package/${target.replace(/^\.\//, "")}`);
    if (LIBRARIES.has(dir)) {
      expect(typesFirst(m.exports)).toEqual([]);
      const targets = [
        ...exportTargets(m.exports),
        m.main ?? "",
        m.module ?? "",
        m.types ?? "",
      ].filter((t) => t !== "./package.json");
      expect(targets.filter((t) => !shipped(t))).toEqual([]);
      expect(m.sideEffects).toBe(false);
    } else {
      // The CLI: a bin whose file starts with a shebang; nothing to import.
      const bin = m.bin?.["websec"] ?? "";
      expect(shipped(bin)).toBe(true);
      expect(files.get(`package/${bin.replace(/^\.\//, "")}`)?.toString("utf8")).toMatch(/^#!/);
    }
  });

  it("has CommonJS type declarations that import no ESM-only package", () => {
    // jose is ESM-only: a .d.cts importing it breaks TypeScript projects
    // that compile to CommonJS (TS1479). Found by npm run verify:install.
    const bad = [...get().files]
      .filter(
        ([p, data]) => p.endsWith(".d.cts") && /from ['"]jose['"]/.test(data.toString("utf8")),
      )
      .map(([p]) => p);
    expect(bad).toEqual([]);
  });

  it("contains no local paths, home folder or user name", () => {
    const user = userInfo().username;
    const needles = [
      ROOT,
      ROOT.replaceAll("\\", "/"),
      ROOT.replaceAll("\\", "\\\\"),
      homedir(),
      homedir().replaceAll("\\", "/"),
      homedir().replaceAll("\\", "\\\\"),
    ].map((n) => n.toLowerCase());
    // A drive path such as C:\Users or D:/projects (not "a:\\" inside a regex).
    const drivePath = /(^|[^a-z0-9])[a-z]:(\\|\\\\|\/)[a-z0-9_ .-]{2,}/gi;
    // The CLI's documented fallback when %SystemRoot% is unset (deps.ts):
    // a Windows default, not a path from this machine.
    const allowed = new Set(["C:\\\\Windows"]);
    // Shared CI and container accounts ("runner" on GitHub Actions) are
    // ordinary English words that the docs use; they identify nobody, so the
    // user-name check is skipped for them (the home-folder check still runs).
    const genericAccounts = new Set([
      "runner",
      "root",
      "node",
      "user",
      "admin",
      "ubuntu",
      "vscode",
    ]);
    const userWord =
      user.length >= 3 && !genericAccounts.has(user.toLowerCase())
        ? new RegExp(`\\b${user.replace(/\W/g, "\\$&")}\\b`, "i")
        : null;
    const leaks: string[] = [];
    for (const [path, data] of get().files) {
      const text = data.toString("utf8");
      const lower = text.toLowerCase();
      if (needles.some((n) => lower.includes(n))) leaks.push(`${path}: absolute path`);
      for (const match of text.matchAll(drivePath)) {
        const found = match[0].replace(/^[^a-z]/i, "");
        if (!allowed.has(found)) leaks.push(`${path}: drive path ${found}`);
      }
      if (userWord?.test(text) === true) leaks.push(`${path}: OS user name`);
    }
    expect(leaks).toEqual([]);
  });

  it("passes publint", async () => {
    const { file } = get();
    const tarball = readFileSync(file);
    const { messages, pkg } = await publint({
      pack: {
        tarball: tarball.buffer.slice(tarball.byteOffset, tarball.byteOffset + tarball.length),
      },
      level: "warning",
    });
    expect(messages.map((msg) => formatMessage(msg, pkg) ?? msg.code)).toEqual([]);
  });

  it.runIf(LIBRARIES.has(dir))(
    "passes arethetypeswrong (types resolve for import and require)",
    () => {
      const result = spawnSync(
        process.execPath,
        [
          join(ROOT, "node_modules", "@arethetypeswrong", "cli", "dist", "index.js"),
          get().file,
          "--format",
          "ascii",
          "--no-color",
          "--no-emoji",
        ],
        { encoding: "utf8" },
      );
      expect(result.status, result.stdout + result.stderr).toBe(0);
    },
    60_000,
  );
});
