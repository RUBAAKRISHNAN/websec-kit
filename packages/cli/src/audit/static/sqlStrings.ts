import { isCode, isCommentLine, lines, type ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

const SQL = String.raw`\b(?:SELECT\b[^\n]*\bFROM|INSERT\s+INTO|UPDATE\b[^\n]*\bSET|DELETE\s+FROM)\b`;
/** SQL in a template literal with ${...}, or a SQL string literal joined with +. */
const BUILT_SQL = new RegExp(
  String.raw`\x60[^\x60]*${SQL}[^\x60]*\$\{|(["'])[^"'\n]*${SQL}[^"'\n]*\1\s*\+`,
  "i",
);

export function checkSqlStrings(ctx: ScanContext): CheckResult {
  const findings: Finding[] = [];
  for (const { path, line, text } of lines(ctx, isCode)) {
    if (isCommentLine(text) || !BUILT_SQL.test(text)) continue;
    findings.push({
      id: "sql-string-building",
      severity: "medium",
      title: "Possible SQL built from strings",
      detail: "If a value in the string comes from a request, this is SQL injection.",
      fix: 'Use parameters: db.all("SELECT * FROM users WHERE name = ?", [name]), or your query builder\'s placeholders.',
      location: `${path}:${String(line)}`,
    });
  }
  return result(findings);
}
