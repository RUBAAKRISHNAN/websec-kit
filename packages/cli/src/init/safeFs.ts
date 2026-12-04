import { lstatSync, realpathSync, writeFileSync } from "node:fs";
import { relative, isAbsolute } from "node:path";

/*
 * File writes for `websec init`. init only ever touches files inside the
 * project folder, and never follows a symlink: a link named
 * security.config.js could point anywhere (~/.bashrc, another project),
 * and writing "through" it would change that file instead.
 */

export type FileState = "missing" | "file" | "unsafe";

/** True when `path` is `dir` itself or inside it (after resolving symlinks in both). */
export function isInsideDir(path: string, dir: string): boolean {
  try {
    const rel = relative(realpathSync(dir), realpathSync(path));
    return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
  } catch {
    return false;
  }
}

/**
 * "missing": nothing there (not even a dangling link); "file": a regular
 * file; "unsafe": a symlink, a folder or anything else we must not write.
 */
export function fileState(path: string): FileState {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat === undefined) return "missing";
  return stat.isFile() ? "file" : "unsafe";
}

/** Creates a NEW file; fails instead of replacing anything that appeared meanwhile. */
export function createFile(path: string, contents: string): void {
  writeFileSync(path, contents, { flag: "wx" });
}

/** Replaces a regular file that fileState() just checked. */
export function replaceFile(path: string, contents: string): void {
  if (fileState(path) !== "file") throw new Error(`${path} is no longer a regular file.`);
  writeFileSync(path, contents);
}
