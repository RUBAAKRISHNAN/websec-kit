/*
 * A small .gitignore reader, used only when git itself can't answer (the
 * project isn't a git repository, or before `git init`). It understands the
 * lines people actually write for env files, not the full gitignore syntax,
 * and answers "not covered" when unsure, so the worst case is an extra
 * warning, never a missed one.
 */

/** Does `pattern` (one .gitignore line, already stripped of "/" and "!") match `name`? */
function matches(pattern: string, name: string): boolean {
  if (pattern === name) return true;
  // "dir/" matches folders only, never a file called "dir".
  if (pattern.endsWith("/")) return false;
  if (pattern === ".env*") return name.startsWith(".env");
  if (pattern === "*.env") return name.endsWith(".env");
  if (pattern === "*") return true;
  return false;
}

/**
 * True when `.gitignore` text keeps `file` (a project-relative path with
 * "/" separators) out of git:
 * - ".env", ".env*", "*.env", "**\/.env" match at any depth;
 * - a leading "/" (e.g. "/.env") anchors the line to the project root only;
 * - a later "!.env" un-ignores it again (last match wins, as in git).
 * ".env.*" does NOT cover ".env" itself.
 */
export function gitignoreCovers(gitignore: string, file: string): boolean {
  const name = file.split("/").pop() ?? file;
  const atRoot = !file.includes("/");
  let covered = false;
  for (const raw of gitignore.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const negated = line.startsWith("!");
    let pattern = negated ? line.slice(1) : line;
    const anchored = pattern.startsWith("/");
    pattern = pattern.replace(/^\//, "").replace(/^\*\*\//, "");
    // Other paths with a "/" in the middle ("config/.env") are not interpreted: treated as no match.
    if (pattern.slice(0, -1).includes("/")) continue;
    if (anchored && !atRoot) continue;
    if (matches(pattern, name)) covered = !negated;
  }
  return covered;
}
