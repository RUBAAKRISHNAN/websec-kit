import { isCode, isCommentLine, lines, type ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

/**
 * Code built from strings at runtime:
 * - eval(...), including window./global./globalThis./self.eval(...);
 * - new Function(...);
 * - setTimeout/setInterval with a string of code;
 * - node:vm: runInNewContext/runInThisContext/runInContext, new vm.Script
 *   (vm is NOT a security sandbox, so it is as dangerous as eval).
 */
const DYNAMIC_CODE = new RegExp(
  [
    String.raw`(?:(?<![\w$.])|\b(?:window|global|globalThis|self)\.)eval\s*\(`,
    String.raw`\bnew\s+Function\s*\(`,
    String.raw`\bset(?:Timeout|Interval)\s*\(\s*["'\x60]`,
    String.raw`\brunIn(?:New|This)?Context\s*\(`,
    String.raw`\bnew\s+vm\.Script\s*\(`,
  ].join("|"),
);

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
