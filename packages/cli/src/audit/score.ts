import type { Finding, Severity } from "./types";

/** Points taken off the score, per check. */
export const WEIGHTS: Record<Severity, number> = { critical: 25, high: 10, medium: 5, low: 2 };

/**
 * 100 minus the weight of each failing check. A check counts ONCE, with its
 * worst severity, however many places it fires: 40 hardcoded secrets are
 * one problem to fix, and shouldn't hide everything else. Never below 0.
 */
export function scoreOf(findings: readonly Finding[]): number {
  const worst = new Map<string, number>();
  for (const f of findings) worst.set(f.id, Math.max(worst.get(f.id) ?? 0, WEIGHTS[f.severity]));
  let total = 0;
  for (const weight of worst.values()) total += weight;
  return Math.max(0, 100 - total);
}
