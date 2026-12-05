import { existsSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { Deps } from "../deps";
import { CliError } from "../errors";
import { scanProject } from "./files";
import { runLiveChecks } from "./live/live";
import { formatJson, formatReport, NOT_CHECKED, type AuditReport } from "./report";
import { scoreOf } from "./score";
import { checkDependencies } from "./static/dependencies";
import { checkEnvFiles } from "./static/envFiles";
import { checkEval } from "./static/evalUse";
import { checkNodeEnv } from "./static/nodeEnv";
import { checkProtections } from "./static/protections";
import { checkSecrets } from "./static/secrets";
import { checkSqlStrings } from "./static/sqlStrings";
import { SEVERITIES, type CheckResult } from "./types";

export interface AuditOptions {
  dir?: string;
  url?: string;
  json: boolean;
  failUnder?: number;
  /** false with --no-burst. */
  burst: boolean;
}

export async function runAudit(options: AuditOptions, deps: Deps): Promise<number> {
  const dir = resolve(deps.cwd, options.dir ?? ".");
  if (!existsSync(dir) || !statSync(dir).isDirectory()) {
    throw new CliError(`${dir} is not a folder.`);
  }

  const ctx = scanProject(dir);
  // A static check "passed" when it ran without findings and without
  // skipping, over the WHOLE project (not when the file scan was cut short).
  const named = (name: string, r: CheckResult): CheckResult => ({
    ...r,
    passed: !ctx.truncated && r.findings.length === 0 && r.skipped.length === 0 ? [name] : [],
  });
  const results: CheckResult[] = [
    named("env-files", await checkEnvFiles(ctx, deps)),
    named("secrets", checkSecrets(ctx)),
    named("protections", checkProtections(ctx)),
    named("dependencies", await checkDependencies(ctx, deps)),
    named("node-env", checkNodeEnv(ctx)),
    named("eval", checkEval(ctx)),
    named("sql-strings", checkSqlStrings(ctx)),
  ];
  if (ctx.truncated) {
    results.push({
      findings: [],
      skipped: [{ id: "files", reason: "only the first 5000 files were scanned" }],
    });
  }
  if (options.url !== undefined) {
    results.push(await runLiveChecks(options.url, { fetch: deps.fetch, burst: options.burst }));
  }

  const findings = results
    .flatMap((r) => r.findings)
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const report: AuditReport = {
    score: scoreOf(findings),
    findings,
    skipped: results.flatMap((r) => r.skipped),
    passed: results.flatMap((r) => r.passed ?? []),
    notChecked: [...NOT_CHECKED],
    scannedDir: dir,
    checkedUrl: options.url ?? null,
  };
  deps.out(options.json ? formatJson(report) : formatReport(report, deps.color));

  if (options.failUnder !== undefined && report.score < options.failUnder) {
    deps.err(
      `websec audit: score ${String(report.score)} is below --fail-under ${String(options.failUnder)}.\n`,
    );
    return 1;
  }
  return 0;
}
