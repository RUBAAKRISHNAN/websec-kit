import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach } from "vitest";
import type { Deps, RunOptions, RunResult } from "../src/deps";

/*
 * Test helpers. Every project a test needs is written to a fresh temp
 * folder (and removed afterwards), so fixture files with fake secrets are
 * never committed where secret scanners would flag them.
 */

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Creates a temp project from a { "relative/path": "contents" } map. */
export function project(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "websec-cli-"));
  made.push(dir);
  for (const [name, contents] of Object.entries(files)) {
    const path = join(dir, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, contents);
  }
  return dir;
}

export const pkg = (extra: Record<string, unknown> = {}): string =>
  JSON.stringify({ name: "demo", version: "1.0.0", ...extra }, null, 2);

export interface RunCall {
  cmd: string;
  args: readonly string[];
  options: RunOptions;
}

export interface FakeDeps extends Deps {
  stdout: string[];
  stderr: string[];
  questions: string[];
  calls: RunCall[];
}

/**
 * Deps with every side effect recorded. `answers` are the yes/no replies
 * to prompts, in order (missing answers count as "no"); `onRun` decides
 * what each external command returns.
 */
export function fakeDeps(
  options: {
    cwd?: string;
    answers?: boolean[];
    interactive?: boolean;
    onRun?: (cmd: string, args: readonly string[]) => RunResult;
    fetch?: typeof fetch;
  } = {},
): FakeDeps {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const questions: string[] = [];
  const calls: RunCall[] = [];
  const answers = [...(options.answers ?? [])];
  return {
    cwd: options.cwd ?? process.cwd(),
    color: false,
    interactive: options.interactive ?? true,
    out: (text) => stdout.push(text),
    err: (text) => stderr.push(text),
    prompt: (question) => {
      questions.push(question);
      return Promise.resolve(answers.shift() ?? false);
    },
    run: (cmd, args, runOptions) => {
      calls.push({ cmd, args, options: runOptions });
      return Promise.resolve(options.onRun?.(cmd, args) ?? { code: 0, stdout: "", stderr: "" });
    },
    fetch:
      options.fetch ?? (() => Promise.reject(new Error("fetch is not available in this test"))),
    stdout,
    stderr,
    questions,
    calls,
  };
}

/** Everything printed to stdout, as one string. */
export const printed = (deps: FakeDeps): string => deps.stdout.join("");
