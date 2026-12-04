import { isCode, isCommentLine, lines, type ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

/** The start of a SQL statement (the parts between keywords may span lines in a template). */
const SQL = /\b(?:SELECT\b[\s\S]*?\bFROM|INSERT\s+INTO|UPDATE\b[\s\S]*?\bSET|DELETE\s+FROM)\b/i;
/**
 * A SQL string literal joined with +, one branch per quote type so that
 * "... name = '" + name (a ' inside "...") is still seen:
 *   "SELECT ... '" + x     'SELECT ... "' + x     x + " WHERE id = " ...
 */
const DQ = String.raw`"[^"\n]*(?:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\b[^"\n]*\bSET|DELETE\s+FROM)\b[^"\n]*"\s*\+`;
const SQ = String.raw`'[^'\n]*(?:SELECT\b[^'\n]*\bFROM|INSERT\s+INTO|UPDATE\b[^'\n]*\bSET|DELETE\s+FROM)\b[^'\n]*'\s*\+`;
const CONCATENATED_SQL = new RegExp(`${DQ}|${SQ}`, "i");
/** Whole template literals; linear (no nested quantifiers), escaped backticks allowed. */
const TEMPLATE = /`(?:[^`\\]|\\[\s\S])*`/g;

const finding = (location: string): Finding => ({
  id: "sql-string-building",
  severity: "medium",
  title: "Possible SQL built from strings",
  detail: "If a value in the string comes from a request, this is SQL injection.",
  fix: 'Use parameters: db.all("SELECT * FROM users WHERE name = ?", [name]), or your query builder\'s placeholders.',
  location,
});

export function checkSqlStrings(ctx: ScanContext): CheckResult {
  const found = new Map<string, Finding>();
  // String concatenation: one line at a time.
  for (const { path, line, text } of lines(ctx, isCode)) {
    if (isCommentLine(text) || !CONCATENATED_SQL.test(text)) continue;
    const location = `${path}:${String(line)}`;
    found.set(location, finding(location));
  }
  // Template literals with ${...}: across lines, reported where the literal starts.
  for (const file of ctx.files.filter((f) => isCode(f.path))) {
    for (const match of file.text.matchAll(TEMPLATE)) {
      const literal = match[0];
      if (!literal.includes("${") || !SQL.test(literal)) continue;
      const before = file.text.slice(0, match.index);
      const lineNumber = before.split("\n").length;
      const lineText = before.slice(before.lastIndexOf("\n") + 1);
      if (isCommentLine(lineText)) continue;
      const location = `${file.path}:${String(lineNumber)}`;
      found.set(location, finding(location));
    }
  }
  // In file order (file name, then line number), like the other checks.
  const order = (f: Finding) => {
    const [, path = "", line = "0"] = /^(.*):(\d+)$/.exec(f.location ?? "") ?? [];
    return { path, line: Number(line) };
  };
  return result(
    [...found.values()].sort((a, b) => {
      const x = order(a);
      const y = order(b);
      return x.path === y.path ? x.line - y.line : x.path < y.path ? -1 : 1;
    }),
  );
}
