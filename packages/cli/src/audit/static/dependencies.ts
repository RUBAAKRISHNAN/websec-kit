import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Deps } from "../../deps";
import type { ScanContext } from "../files";
import { result, type CheckResult, type Finding, type Severity } from "../types";

const AUDIT_TIMEOUT_MS = 60_000;

/** npm's levels, worst first, and how they map to ours. */
const LEVELS: [level: "critical" | "high" | "moderate" | "low", severity: Severity][] = [
  ["critical", "critical"],
  ["high", "high"],
  ["moderate", "medium"],
  ["low", "low"],
];

interface AuditJson {
  metadata?: { vulnerabilities?: Partial<Record<string, number>> };
}

/** Summarises `npm audit --json`: one finding per severity level that has vulnerabilities. */
export async function checkDependencies(ctx: ScanContext, deps: Deps): Promise<CheckResult> {
  if (!existsSync(join(ctx.dir, "package-lock.json"))) {
    return result(
      [],
      [{ id: "dependencies", reason: "no package-lock.json (npm audit needs one)" }],
    );
  }
  // npm audit exits 1 when it finds vulnerabilities, so the exit code alone means nothing.
  const run = await deps.run("npm", ["audit", "--json"], {
    cwd: ctx.dir,
    timeoutMs: AUDIT_TIMEOUT_MS,
  });
  let counts: Partial<Record<string, number>> | undefined;
  try {
    counts = (JSON.parse(run.stdout) as AuditJson).metadata?.vulnerabilities;
  } catch {
    counts = undefined;
  }
  if (counts === undefined) {
    return result(
      [],
      [{ id: "dependencies", reason: "could not run npm audit (offline, or no registry access)" }],
    );
  }

  const findings: Finding[] = [];
  for (const [level, severity] of LEVELS) {
    const n = counts[level] ?? 0;
    if (n <= 0) continue;
    findings.push({
      id: `dependencies-${level}`,
      severity,
      title: `${String(n)} ${level} ${n === 1 ? "vulnerability" : "vulnerabilities"} in dependencies`,
      detail: "Reported by npm audit for packages in package-lock.json.",
      fix: 'Run "npm audit" for details and "npm audit fix" to update; for anything left, upgrade or replace the package.',
    });
  }
  return result(findings);
}
