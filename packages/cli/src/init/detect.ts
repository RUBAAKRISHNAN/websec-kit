import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileState, isInsideDir } from "./safeFs";
import { CliError } from "../errors";

export type PackageManager = "npm" | "pnpm" | "yarn" | "bun";

export interface ProjectInfo {
  dir: string;
  usesExpress: boolean;
  typescript: boolean;
  /** How .js files in this package are loaded ("type": "module" or not). */
  module: "esm" | "cjs";
  packageManager: PackageManager;
  /** The app's entry file, relative to dir, if one was found. */
  entry: string | undefined;
  hasWebsecKit: boolean;
}

interface PackageJson {
  type?: unknown;
  main?: unknown;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

/** The lockfile says which package manager the project uses. */
const LOCKFILES: [string, PackageManager][] = [
  ["pnpm-lock.yaml", "pnpm"],
  ["yarn.lock", "yarn"],
  ["bun.lockb", "bun"],
  ["bun.lock", "bun"],
];

/** Where Express apps usually start, in the order we look. */
const ENTRY_CANDIDATES = ["src/app", "src/server", "src/index", "app", "server", "index"].flatMap(
  (base) => [`${base}.ts`, `${base}.js`, `${base}.mjs`, `${base}.cjs`],
);

export function detectProject(dir: string): ProjectInfo {
  const manifestPath = join(dir, "package.json");
  if (!existsSync(manifestPath)) {
    throw new CliError(
      `No package.json in ${dir}. Run websec init in your project's folder (or pass --dir).`,
    );
  }
  let manifest: PackageJson;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as PackageJson;
  } catch {
    throw new CliError(`${manifestPath} is not valid JSON.`);
  }
  const deps = { ...manifest.devDependencies, ...manifest.dependencies };
  const main = typeof manifest.main === "string" ? manifest.main : undefined;
  // The entry may later be edited, so it must be a regular file inside the
  // project: never a symlink, and never "main": "../other/app.js".
  const usable = (file: string) => {
    const path = join(dir, file);
    return fileState(path) === "file" && isInsideDir(path, dir);
  };
  const entry = main !== undefined && usable(main) ? main : ENTRY_CANDIDATES.find((c) => usable(c));

  return {
    dir,
    usesExpress: "express" in deps,
    typescript: "typescript" in deps || existsSync(join(dir, "tsconfig.json")),
    module: manifest.type === "module" ? "esm" : "cjs",
    packageManager: LOCKFILES.find(([file]) => existsSync(join(dir, file)))?.[1] ?? "npm",
    entry,
    hasWebsecKit: "websec-kit" in deps,
  };
}
