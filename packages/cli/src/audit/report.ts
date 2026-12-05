import { styleText } from "node:util";
import { SEVERITIES, type Finding, type Severity, type Skipped } from "./types";

export interface AuditReport {
  score: number;
  findings: Finding[];
  skipped: Skipped[];
  /** Checks that ran completely and found nothing. */
  passed: string[];
  /** Risks this tool cannot see at all, whatever the score. */
  notChecked: string[];
  scannedDir: string;
  checkedUrl: string | null;
}

/**
 * What a code scan and a few HTTP requests cannot see. The NodeGoat trial
 * scored 36/100 while all of these were still open.
 */
export const NOT_CHECKED: readonly string[] = [
  "password storage (plaintext or weak hashing)",
  "session fixation (session id not renewed at login)",
  "access control: roles, admin-only routes, and object ownership beyond requireOwner()",
  "open redirects",
  "server-side request forgery",
  "business logic",
];

type Style = Parameters<typeof styleText>[0];
const SEVERITY_STYLE: Record<Severity, Style> = {
  critical: ["bold", "red"],
  high: "red",
  medium: "yellow",
  low: "cyan",
};

/** The terminal report: score first, then findings grouped by severity, each with its fix. */
export function formatReport(report: AuditReport, color: boolean): string {
  // Colours only on a terminal; validateStream is off because we decide that ourselves.
  const paint = (style: Style, text: string) =>
    color ? styleText(style, text, { validateStream: false }) : text;
  const scoreStyle: Style = report.score >= 90 ? "green" : report.score >= 70 ? "yellow" : "red";
  const out: string[] = [];

  out.push(
    `${paint("bold", "websec audit")}  ${report.scannedDir}${report.checkedUrl === null ? "" : `  +  ${report.checkedUrl}`}`,
  );
  out.push(`Score: ${paint(["bold", scoreStyle], `${String(report.score)}/100`)}`);
  if (report.findings.length === 0) out.push("", "No findings.");

  for (const severity of SEVERITIES) {
    const group = report.findings.filter((f) => f.severity === severity);
    if (group.length === 0) continue;
    out.push(
      "",
      paint(SEVERITY_STYLE[severity], `${severity.toUpperCase()} (${String(group.length)})`),
    );
    for (const f of group) {
      out.push(`  - ${f.title}${f.location === undefined ? "" : `  [${f.location}]`}`);
      if (f.detail !== "") out.push(`    ${f.detail}`);
      out.push(`    ${paint("green", "Fix:")} ${f.fix}`);
    }
  }
  if (report.passed.length > 0) out.push("", `Passed: ${report.passed.join(", ")}`);
  out.push("", paint("dim", `Not checked by websec audit: ${report.notChecked.join("; ")}.`));
  if (report.skipped.length > 0) {
    out.push("", paint("dim", "Skipped"));
    for (const s of report.skipped) out.push(paint("dim", `  - ${s.id}: ${s.reason}`));
  }
  out.push(
    "",
    paint("dim", "These checks are heuristics: a clean report is not proof of security."),
  );
  return `${out.join("\n")}\n`;
}

export function formatJson(report: AuditReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
