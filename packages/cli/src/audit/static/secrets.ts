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
  /\b[\w$]*(?:secret|password|passwd|api[_-]?key|token|(?:crypto|encrypt(?:ion)?|signing|private|session|cookie|hmac|master)[_-]?key)[\w$]*["']?\s*[:=]\s*(["'`])([^"'`\n]{12,})\1/i;

/** Values that are clearly placeholders, not secrets. */
const PLACEHOLDER =
  /^(?:change[-_ ]?me|your[-_ ]|example|placeholder|dummy|test|xxx|\*{3}|<|todo)/i;

/**
 * `process.env.JWT_SECRET || "fallback-value"`: the fallback IS a hardcoded
 * secret, used whenever the variable is missing.
 */
const ENV_FALLBACK = /process\.env\b[^\n]*?(?:\|\||\?\?)\s*(["'`])([^"'`\n]{12,})\1/;
const SECRET_NAME =
  /secret|password|passwd|api[_-]?key|token|(?:crypto|encrypt(?:ion)?|signing|private|session|cookie|hmac|master)[_-]?key/i;

/**
 * A key FILE path, e.g. privateKey: "./keys/server.pem": where a key lives,
 * not the key. It must end in a key-file extension; base64 has no ".", so a
 * secret that merely starts with "/" is still a secret.
 */
const FILE_PATH = /^(?:\.{1,2}\/|~\/|[a-z]:\\|\/)?(?:[\w.-]+[/\\])*[\w-]+\.(?:pem|key|crt|cer|p12|pfx|der)$/i;

/** Placeholders, interpolations, prose (spaces), URLs and file paths are not secrets. */
function looksReal(value: string): boolean {
  return (
    !value.includes("${") &&
    !PLACEHOLDER.test(value) &&
    !/\s/.test(value) &&
    !/^[a-z][a-z+.-]*:\/\//i.test(value) &&
    !FILE_PATH.test(value)
  );
}

/** Real .env files hold secrets by design; checkEnvFiles is about those. */
const isRealEnvFile = (path: string): boolean =>
  /(?:^|\/)\.env(?:\.[\w-]+)?$/.test(path) && !/\.(?:example|sample|template|dist)$/.test(path);
/**
 * Dockerfiles and .env templates are full of NAME=value lines that are
 * usually placeholders, so only exact key formats count there.
 */
const knownFormatsOnly = (path: string): boolean =>
  /(?:^|\/)Dockerfile/.test(path) || /(?:^|\/)\.env\.[\w-]+$/.test(path);

export function checkSecrets(ctx: ScanContext): CheckResult {
  const findings: Finding[] = [];
  for (const { path, line, text } of lines(ctx, (p) => !isRealEnvFile(p))) {
    if (isCommentLine(text)) continue;
    // Key formats are checked on every line, process.env lines included.
    const known = KNOWN_FORMATS.find((p) => p.regex.test(text));
    let assigned: RegExpExecArray | null = null;
    if (!knownFormatsOnly(path)) {
      if (!/process\.env/.test(text)) assigned = SECRET_ASSIGNMENT.exec(text);
      else if (SECRET_NAME.test(text)) assigned = ENV_FALLBACK.exec(text);
    }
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
