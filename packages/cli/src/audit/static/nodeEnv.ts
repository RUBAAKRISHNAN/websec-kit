import { isCode, isCommentLine, lines, type ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

const SETS_PRODUCTION = /NODE_ENV\s*[=:]?\s*["']?production\b/;
const FORCES_DEVELOPMENT =
  /app\.set\(\s*["']env["']\s*,\s*["']development["']|process\.env\.NODE_ENV\s*=\s*["']development["']/;

/**
 * Express and websec-kit behave differently in production (no stack traces,
 * strict secrets). Production must say so, and code must not force
 * development mode.
 */
export function checkNodeEnv(ctx: ScanContext): CheckResult {
  const findings: Finding[] = [];
  const declared =
    Object.values(ctx.packageJson?.scripts ?? {}).some((s) => SETS_PRODUCTION.test(s)) ||
    ctx.files.some(
      (f) =>
        // Not .env.example: a template doesn't set anything where the app runs.
        /(?:^|\/)(?:Dockerfile[\w.-]*|docker-compose[\w.-]*\.ya?ml|ecosystem\.config\.[cm]?js)$/.test(
          f.path,
        ) && SETS_PRODUCTION.test(f.text),
    );
  if (!declared) {
    findings.push({
      id: "node-env-not-production",
      severity: "low",
      title: "NODE_ENV=production is not set anywhere in the project",
      detail:
        "Without it Express shows stack traces in error pages. (websec-kit itself fails closed and uses production rules when NODE_ENV is unset.)",
      fix: 'Set NODE_ENV=production where the app is deployed: the start script, Dockerfile ("ENV NODE_ENV=production") or the host\'s settings.',
    });
  }
  for (const { path, line, text } of lines(ctx, isCode)) {
    if (isCommentLine(text) || !FORCES_DEVELOPMENT.test(text)) continue;
    findings.push({
      id: "node-env-hardcoded",
      severity: "medium",
      title: "Code forces development mode",
      detail: "Development mode turns on detailed error pages, even in production.",
      fix: "Remove it and let the environment decide NODE_ENV.",
      location: `${path}:${String(line)}`,
    });
  }
  return result(findings);
}
