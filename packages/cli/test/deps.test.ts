import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { realDeps } from "../src/deps";

/** A readable stream that answers prompts with `lines`, marked as a terminal or not. */
function input(lines: string[], isTTY = true) {
  const stream = Object.assign(new PassThrough(), { isTTY });
  stream.end(lines.map((l) => `${l}\n`).join(""));
  return stream;
}
const output = (isTTY = false) => Object.assign(new PassThrough(), { isTTY });

describe("real deps", () => {
  it("asks yes/no questions; only y or yes means yes", async () => {
    for (const [answer, expected] of [
      ["y", true],
      ["YES", true],
      ["", false],
      ["n", false],
      ["sure", false],
    ] as const) {
      const deps = realDeps({ stdin: input([answer]), stdout: output(), stderr: output() });
      expect(await deps.prompt("Continue?")).toBe(expected);
    }
  });

  it("never says yes when nobody can answer (not a terminal)", async () => {
    const deps = realDeps({ stdin: input(["y"], false), stdout: output(), stderr: output() });
    expect(deps.interactive).toBe(false);
    expect(await deps.prompt("Overwrite?")).toBe(false);
  });

  it("uses colour only on a terminal, and honours NO_COLOR and FORCE_COLOR", () => {
    const base = { stdin: input([]), stderr: output() };
    expect(realDeps({ ...base, stdout: output(true), env: {} }).color).toBe(true);
    expect(realDeps({ ...base, stdout: output(false), env: {} }).color).toBe(false);
    expect(realDeps({ ...base, stdout: output(true), env: { NO_COLOR: "1" } }).color).toBe(false);
    expect(realDeps({ ...base, stdout: output(false), env: { FORCE_COLOR: "1" } }).color).toBe(
      true,
    );
  });

  it("writes output to the given streams", () => {
    const stdout = output();
    const stderr = output();
    const deps = realDeps({ stdin: input([]), stdout, stderr });
    deps.out("hello");
    deps.err("oops");
    expect(String(stdout.read())).toBe("hello");
    expect(String(stderr.read())).toBe("oops");
  });

  it("runs commands without a shell and reports exit codes", async () => {
    const deps = realDeps({ stdin: input([]), stdout: output(), stderr: output() });
    const ok = await deps.run(process.execPath, ["-e", "process.stdout.write('hi')"], {
      cwd: process.cwd(),
      timeoutMs: 10_000,
    });
    expect(ok).toEqual({ code: 0, stdout: "hi", stderr: "" });
    const failed = await deps.run(process.execPath, ["-e", "process.exit(3)"], {
      cwd: process.cwd(),
      timeoutMs: 10_000,
    });
    expect(failed.code).toBe(3);
    const missing = await deps.run("websec-no-such-command", [], {
      cwd: process.cwd(),
      timeoutMs: 10_000,
    });
    expect(missing.code).not.toBe(0);
  });

  it("refuses arguments with shell characters", async () => {
    const deps = realDeps({ stdin: input([]), stdout: output(), stderr: output() });
    await expect(
      deps.run("npm", ["install", "x;rm -rf /"], { cwd: process.cwd(), timeoutMs: 1000 }),
    ).rejects.toThrow(/unsafe argument/);
  });
});

describe("cmd scripts on Windows (NodeGoat trial: DEP0190)", () => {
  it.runIf(process.platform === "win32")(
    "runs a .cmd script with its arguments and no shell-with-args deprecation warning",
    async () => {
      const { mkdtempSync, writeFileSync } = await import("node:fs");
      const { tmpdir } = await import("node:os");
      const { join } = await import("node:path");
      const dir = mkdtempSync(join(tmpdir(), "websec-cmd-"));
      writeFileSync(join(dir, "websec-echo-args.cmd"), "@echo off\r\necho [%1] [%2]\r\n");
      const warnings: string[] = [];
      const onWarning = (w: Error & { code?: string }): void => {
        warnings.push(w.code ?? w.name);
      };
      process.on("warning", onWarning);
      try {
        const deps = realDeps({
          stdin: input([]),
          stdout: output(),
          stderr: output(),
          env: { ...process.env, PATH: `${dir};${process.env["PATH"] ?? ""}` },
        });
        const res = await deps.run("websec-echo-args", ["first", "v1.2"], {
          cwd: process.cwd(),
          timeoutMs: 10_000,
        });
        await new Promise((resolve) => setImmediate(resolve));
        expect(res.code).toBe(0);
        expect(res.stdout.trim()).toBe("[first] [v1.2]");
        expect(warnings).not.toContain("DEP0190");
      } finally {
        process.off("warning", onWarning);
      }
    },
  );
});
