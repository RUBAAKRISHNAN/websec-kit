import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Deps } from "../../deps";
import type { ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

/** .env files that hold real values. Templates are meant to be committed. */
const ENV_FILE = /(?:^|\/)\.env(?:\.[\w-]+)?$/;
const TEMPLATE = /\.(?:example|sample|template|dist)$/;
/** A .gitignore line that covers a plain ".env". */
const IGNORES_ENV = /^\s*(?:\/?\.env\*?|\*\.env|\/?\.env\/?|\.env\.\*)\s*$/m;

const GIT_TIMEOUT_MS = 15_000;

/**
 * `.env` files hold the secrets. Committed once, they stay in git history
 * forever (and in every clone and fork), even after the file is deleted.
 */
export async function checkEnvFiles(ctx: ScanContext, deps: Deps): Promise<CheckResult> {
  const envFiles = ctx.files
    .map((f) => f.path)
    .filter((p) => ENV_FILE.test(p) && !TEMPLATE.test(p));
  const git = (args: string[]) =>
    deps.run("git", args, { cwd: ctx.dir, timeoutMs: GIT_TIMEOUT_MS });
  const inGit = (await git(["rev-parse", "--is-inside-work-tree"])).stdout.trim() === "true";
  const gitignorePath = join(ctx.dir, ".gitignore");
  const gitignore = existsSync(gitignorePath) ? readFileSync(gitignorePath, "utf8") : "";
  const findings: Finding[] = [];

  if (envFiles.length === 0) {
    // Nothing to leak today; still make sure a future .env can't be committed by accident.
    if (!inGit && !IGNORES_ENV.test(gitignore)) {
      findings.push({
        id: "env-not-in-gitignore",
        severity: "low",
        title: ".gitignore does not list .env",
        detail: "A .env file created later could be committed by accident.",
        fix: 'Add a line ".env" to .gitignore.',
      });
    }
    return result(findings);
  }

  for (const path of envFiles) {
    if (inGit && (await git(["ls-files", "--error-unmatch", "--", path])).code === 0) {
      findings.push({
        id: "env-committed",
        severity: "critical",
        title: `${path} is committed to git`,
        detail: "Everyone with access to the repository (and its history) can read these secrets.",
        fix: `Rotate every secret in ${path} now, then run "git rm --cached ${path}", add it to .gitignore and commit. Old values stay in git history, so rotating is the real fix.`,
        location: path,
      });
      continue;
    }
    const ignored = inGit
      ? (await git(["check-ignore", "-q", "--", path])).code === 0
      : IGNORES_ENV.test(gitignore);
    if (!ignored) {
      findings.push({
        id: "env-not-ignored",
        severity: "high",
        title: `${path} is not ignored by git`,
        detail: "The next `git add .` would commit your secrets.",
        fix: `Add "${path.split("/").pop() ?? path}" (or ".env*") to .gitignore.`,
        location: path,
      });
    }
  }
  return result(findings);
}
