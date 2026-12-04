import { isCode, isCommentLine, lines, type ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

/** eval(...), new Function(...), and setTimeout/setInterval with a string of code. */
const DYNAMIC_CODE =
  /(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]/;

export function checkEval(ctx: ScanContext): CheckResult {
  const findings: Finding[] = [];
  for (const { path, line, text } of lines(ctx, isCode)) {
    if (isCommentLine(text) || !DYNAMIC_CODE.test(text)) continue;
    findings.push({
      id: "eval",
      severity: "high",
      title: "Code is built from strings at runtime (eval)",
      detail:
        "If any part of the string comes from a request, an attacker can run code on your server.",
      fix: "Replace eval/new Function with normal code (JSON.parse for data, a lookup table for dynamic choices); pass functions, not strings, to setTimeout.",
      location: `${path}:${String(line)}`,
    });
  }
  return result(findings);
}
