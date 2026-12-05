/*
 * What every audit check returns. A finding always carries a concrete fix,
 * so the report tells you what to do, not only what is wrong.
 */

export type Severity = "critical" | "high" | "medium" | "low";

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];

export interface Finding {
  /** Stable id of the check that produced it (the score counts each id once). */
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  fix: string;
  /** "path:line" for code findings, a header or cookie name for live ones. */
  location?: string;
}

/** A check that could not run here, and why (not counted in the score). */
export interface Skipped {
  id: string;
  reason: string;
}

export interface CheckResult {
  findings: Finding[];
  skipped: Skipped[];
  /** Names of the checks that ran completely and found nothing. */
  passed?: string[];
}

export const result = (findings: Finding[] = [], skipped: Skipped[] = []): CheckResult => ({
  findings,
  skipped,
});
