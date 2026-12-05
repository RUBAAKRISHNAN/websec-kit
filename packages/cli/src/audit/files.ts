import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

/*
 * Reads the project's text files once, for all static checks. Generated
 * and third-party folders are skipped, as are symlinks (they could point
 * outside the project) and files over 1 MB (minified bundles, data).
 */

export interface SourceFile {
  /** Relative path with forward slashes, e.g. "src/app.js". */
  path: string;
  text: string;
}

export interface ScanContext {
  dir: string;
  files: SourceFile[];
  /** Parsed package.json, if there is a valid one. */
  packageJson: PackageJson | undefined;
  /** true when the file limit was reached and some files were not read. */
  truncated: boolean;
}

export interface PackageJson {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "coverage", ".next", "out"]);
const TEXT_FILE =
  /(?:\.(?:[cm]?[jt]sx?|json|ya?ml|env(?:\.[\w-]+)?)|^\.env(?:\.[\w-]+)?|^Dockerfile(?:\.[\w-]+)?|^Procfile)$/;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES = 5000;

export function scanProject(dir: string): ScanContext {
  const files: SourceFile[] = [];
  let truncated = false;
  const walk = (folder: string): void => {
    const entries = readdirSync(folder, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        truncated = true;
        return;
      }
      const full = join(folder, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(full);
        continue;
      }
      if (!entry.isFile() || !TEXT_FILE.test(entry.name)) continue;
      if (entry.name === "package-lock.json" || lstatSync(full).size > MAX_FILE_BYTES) continue;
      files.push({
        path: relative(dir, full).split(sep).join("/"),
        text: readFileSync(full, "utf8"),
      });
    }
  };
  walk(dir);
  // Files are listed folder by folder; sort the whole list so reports are stable.
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const manifest = files.find((f) => f.path === "package.json");
  let packageJson: PackageJson | undefined;
  try {
    packageJson = manifest === undefined ? undefined : (JSON.parse(manifest.text) as PackageJson);
  } catch {
    packageJson = undefined;
  }
  return { dir, files, packageJson, truncated };
}

/** Code files only (the checks for eval, SQL and NODE_ENV look at these). */
export const isCode = (path: string): boolean => /\.[cm]?[jt]sx?$/.test(path);

/** Every line of every matching file, with 1-based line numbers. */
export function* lines(
  ctx: ScanContext,
  include: (path: string) => boolean,
): Generator<{ path: string; line: number; text: string }> {
  for (const file of ctx.files) {
    if (!include(file.path)) continue;
    const split = file.text.split(/\r?\n/);
    for (let i = 0; i < split.length; i++) {
      yield { path: file.path, line: i + 1, text: split[i] ?? "" };
    }
  }
}

/** Lines that are only a comment ("//", "/*", " * ") are skipped by pattern checks. */
export const isCommentLine = (text: string): boolean => /^\s*(?:\/\/|\/\*|\*)/.test(text);
