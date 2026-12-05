import { describe, expect, it } from "vitest";
import { scoreOf } from "../src/audit/score";
import type { Finding } from "../src/audit/types";
import { runCli } from "../src/cli";
import { fakeDeps, pkg, printed, project } from "./helpers";

const finding = (id: string, severity: Finding["severity"]): Finding => ({
  id,
  severity,
  title: id,
  detail: "",
  fix: "",
});

describe("score", () => {
  it("starts at 100 and subtracts by severity", () => {
    expect(scoreOf([])).toBe(100);
    expect(
      scoreOf([
        finding("a", "critical"),
        finding("b", "high"),
        finding("c", "medium"),
        finding("d", "low"),
      ]),
    ).toBe(100 - 25 - 10 - 5 - 2);
  });

  it("deducts once per check, using its worst severity, and never below 0", () => {
    const many = Array.from({ length: 40 }, () => finding("hardcoded-secret", "high"));
    expect(scoreOf([...many, finding("hardcoded-secret", "critical")])).toBe(75);
    const lots = Array.from({ length: 10 }, (_v, i) => finding(`x${String(i)}`, "critical"));
    expect(scoreOf(lots)).toBe(0);
  });
});

describe("websec audit", () => {
  const insecure = () =>
    project({
      "package.json": pkg({ dependencies: { express: "5" }, scripts: { start: "node app.js" } }),
      "app.js": 'const express = require("express");\neval(process.argv[2]);\n',
    });
  const clean = () =>
    project({
      "package.json": pkg({
        dependencies: { express: "5", "websec-kit": "0.0.0" },
        scripts: { start: "NODE_ENV=production node app.js" },
      }),
      ".gitignore": ".env\n",
      "app.js": 'import { websec } from "websec-kit";\napp.use(websec());\n',
    });

  it("prints a grouped report with a score and a fix for every finding", async () => {
    const deps = fakeDeps({ cwd: insecure() });
    expect(await runCli(["audit"], deps)).toBe(0);
    const out = printed(deps);
    expect(out).toMatch(/Score: \d+\/100/);
    expect(out).toMatch(/HIGH/);
    expect(out).toMatch(/eval/);
    expect(out.match(/Fix: /g)?.length).toBeGreaterThanOrEqual(4);
    expect(out).toMatch(/Skipped/);
  });

  it("prints only JSON with --json", async () => {
    const deps = fakeDeps({ cwd: insecure() });
    await runCli(["audit", "--json"], deps);
    const report = JSON.parse(printed(deps)) as {
      score: number;
      findings: Finding[];
      skipped: unknown[];
      checkedUrl: string | null;
    };
    expect(report.score).toBeLessThan(100);
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.checkedUrl).toBeNull();
    expect(Array.isArray(report.skipped)).toBe(true);
  });

  it("claims no static check passed when only part of the project was scanned", async () => {
    const files: Record<string, string> = { "package.json": pkg() };
    for (let i = 0; i <= 5000; i++) files[`src/f${String(i)}.js`] = "1;\n";
    const deps = fakeDeps({ cwd: project(files) });
    await runCli(["audit", "--json"], deps);
    const report = JSON.parse(printed(deps)) as { passed: string[]; skipped: { id: string }[] };
    expect(report.skipped.map((s) => s.id)).toContain("files");
    expect(report.passed).toEqual([]);
  }, 60_000);

  it("lists the checks that passed and what the audit cannot check (NodeGoat trial)", async () => {
    const deps = fakeDeps({ cwd: insecure() });
    await runCli(["audit", "--json"], deps);
    const report = JSON.parse(printed(deps)) as {
      findings: Finding[];
      passed: string[];
      notChecked: string[];
    };
    // eval was found, so "eval" did not pass; secrets and sql-strings found nothing.
    expect(report.passed).toContain("secrets");
    expect(report.passed).toContain("sql-strings");
    expect(report.passed).not.toContain("eval");
    expect(report.notChecked.join(" ")).toMatch(/password storage/);
    expect(report.notChecked.join(" ")).toMatch(/access control|roles/);
    const text = fakeDeps({ cwd: insecure() });
    await runCli(["audit"], text);
    expect(printed(text)).toMatch(/Passed: .*secrets/);
    expect(printed(text)).toMatch(/Not checked by websec audit:/);
  });

  it("exits 1 below --fail-under, 0 at or above it", async () => {
    expect(
      await runCli(["audit", "--json", "--fail-under", "80"], fakeDeps({ cwd: insecure() })),
    ).toBe(1);
    expect(
      await runCli(["audit", "--json", "--fail-under", "80"], fakeDeps({ cwd: clean() })),
    ).toBe(0);
    const deps = fakeDeps({ cwd: insecure() });
    await runCli(["audit", "--fail-under", "80"], deps);
    expect(deps.stderr.join("")).toMatch(/below --fail-under 80/);
  });

  it("uses --dir, and exits 2 for a folder that doesn't exist", async () => {
    const deps = fakeDeps();
    expect(await runCli(["audit", "--json", "--dir", clean()], deps)).toBe(0);
    expect((JSON.parse(printed(deps)) as { score: number }).score).toBe(100);
    const missing = fakeDeps();
    expect(await runCli(["audit", "--dir", "/no/such/websec/folder"], missing)).toBe(2);
    expect(missing.stderr.join("")).toMatch(/not a folder/);
  });

  it("exits 2 with a clear message when --url can't be reached", async () => {
    const deps = fakeDeps({ cwd: clean() });
    expect(await runCli(["audit", "--url", "http://127.0.0.1:9", "--no-burst"], deps)).toBe(2);
    expect(deps.stderr.join("")).toMatch(/Could not reach/);
  });

  it("rejects a non-http --url", async () => {
    const deps = fakeDeps();
    expect(await runCli(["audit", "--url", "file:///etc/passwd"], deps)).toBe(2);
    expect(deps.stderr.join("")).toMatch(/http:\/\/ or https:\/\//);
  });
});

describe("report colours", () => {
  it("colours the terminal report only when colour is on, and says when there are no findings", async () => {
    const { formatReport } = await import("../src/audit/report");
    const report = {
      score: 55,
      findings: (["critical", "high", "medium", "low"] as const).map((s) => finding(s, s)),
      skipped: [{ id: "hsts", reason: "http" }],
      passed: ["cors"],
      notChecked: ["business logic"],
      scannedDir: "/app",
      checkedUrl: "http://localhost:3000/",
    };
    const coloured = formatReport(report, true);
    expect(coloured).toContain("\u001b[");
    expect(coloured).toContain("http://localhost:3000/");
    expect(formatReport(report, false)).not.toContain("\u001b[");
    for (const score of [95, 75]) {
      expect(formatReport({ ...report, score, findings: [] }, true)).toContain("No findings.");
    }
  });
});
