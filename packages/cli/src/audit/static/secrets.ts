import { isCommentLine, lines, type ScanContext } from "../files";
import { result, type CheckResult, type Finding, type Severity } from "../types";

/*
 * Basic hardcoded-secret detection. It is a heuristic: it finds common
 * mistakes, not every secret. The matched VALUE is never printed or put in
 * the JSON output, only where it is and what kind it looks like (printing
 * it would copy the secret into CI logs).
 */

interface Pattern {
  kind: string;
  severity: Severity;
  regex: RegExp;
}

const KNOWN_FORMATS: Pattern[] = [
  { kind: "private key", severity: "critical", regex: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/ },
  { kind: "AWS access key id", severity: "critical", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { kind: "Stripe live key", severity: "critical", regex: /\b[sr]k_live_[0-9A-Za-z]{16,}\b/ },
  {
    kind: "GitHub token",
    severity: "critical",
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b/,
  },
  { kind: "Slack token", severity: "critical", regex: /\bxox[abpr]-[A-Za-z0-9-]{10,}/ },
];

/** name = "value" (or name: "value"), where the name sounds secret and the value is 12+ characters. */
const SECRET_ASSIGNMENT =
  /\b[\w$]*(?:secret|password|passwd|api[_-]?key|token)[\w$]*["']?\s*[:=]\s*(["'`])([^"'`\n]{12,})\1/i;

/** Values that are clearly placeholders, not secrets. */
const PLACEHOLDER =
  /^(?:change[-_ ]?me|your[-_ ]|example|placeholder|dummy|test|xxx|\*{3}|<|todo)/i;

function looksReal(value: string): boolean {
  return !value.includes("${") && !PLACEHOLDER.test(value);
}

/** Secrets in .env files are expected; that's what checkEnvFiles is about. */
const scanned = (path: string): boolean =>
  !/(?:^|\/)\.env(?:\.[\w-]+)?$/.test(path) && !/(?:^|\/)Dockerfile/.test(path);

export function checkSecrets(ctx: ScanContext): CheckResult {
  const findings: Finding[] = [];
  for (const { path, line, text } of lines(ctx, scanned)) {
    if (isCommentLine(text) || /process\.env/.test(text)) continue;
    const known = KNOWN_FORMATS.find((p) => p.regex.test(text));
    const assigned = SECRET_ASSIGNMENT.exec(text);
    const kind =
      known !== undefined
        ? { kind: known.kind, severity: known.severity }
        : assigned !== null && looksReal(assigned[2] ?? "")
          ? { kind: "secret-looking value", severity: "high" as const }
          : undefined;
    if (kind === undefined) continue;
    findings.push({
      id: "hardcoded-secret",
      severity: kind.severity,
      title: `Possible hardcoded secret (${kind.kind})`,
      detail:
        "Secrets in source code end up in git history, logs, bundles and every copy of the repo.",
      fix: "Move it to an environment variable (process.env.NAME, listed in .env.example), and rotate it if it was ever committed.",
      location: `${path}:${String(line)}`,
    });
  }
  return result(findings);
}
