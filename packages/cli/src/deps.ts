import { execFile } from "node:child_process";
import { createInterface } from "node:readline/promises";

/*
 * Everything the CLI does to the outside world goes through this object:
 * printing, asking, running other programs, HTTP. Commands receive it as a
 * parameter, so tests can pass fakes and check exactly what would happen
 * (no real installs, no network).
 */

export interface RunOptions {
  cwd: string;
  timeoutMs: number;
}

export interface RunResult {
  /** The program's exit code; non-zero (127) when it couldn't be started or timed out. */
  code: number;
  stdout: string;
  stderr: string;
}

export interface Deps {
  /** The folder commands work in unless --dir says otherwise. */
  cwd: string;
  /** Whether output may use ANSI colours. */
  color: boolean;
  /** Whether a person can answer prompts (stdin is a terminal). */
  interactive: boolean;
  out(text: string): void;
  err(text: string): void;
  /** A yes/no question. Defaults to NO, and is always no when nobody can answer. */
  prompt(question: string): Promise<boolean>;
  /** Runs a program WITHOUT a shell (arguments are never interpreted). */
  run(cmd: string, args: readonly string[], options: RunOptions): Promise<RunResult>;
  fetch: typeof fetch;
}

type Readable = NodeJS.ReadableStream & { isTTY?: boolean };
type Writable = NodeJS.WritableStream & { isTTY?: boolean };

export interface RealDepsOptions {
  stdin: Readable;
  stdout: Writable;
  stderr: Writable;
  env: Record<string, string | undefined>;
  cwd: string;
}

/**
 * On Windows, npm, pnpm, yarn and npx are .cmd scripts, which Node can only
 * start through a shell. For those (on every platform, so behaviour is the
 * same everywhere) each argument must be plain: letters, digits and
 * @ . / : = + - _ only, so nothing a shell would interpret can get through.
 */
const NEEDS_SHELL_ON_WINDOWS = new Set(["npm", "pnpm", "yarn", "npx"]);
const PLAIN_ARGUMENT = /^[\w@./:=+-]+$/;

const MAX_OUTPUT = 20 * 1024 * 1024;

export function realDeps(options: Partial<RealDepsOptions> = {}): Deps {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;
  const env = options.env ?? process.env;
  const interactive = stdin.isTTY === true;
  // NO_COLOR (no-color.org) wins; FORCE_COLOR forces; otherwise only on a terminal.
  const color =
    env["NO_COLOR"] === undefined && (env["FORCE_COLOR"] !== undefined || stdout.isTTY === true);

  return {
    cwd: options.cwd ?? process.cwd(),
    color,
    interactive,
    out: (text) => {
      stdout.write(text);
    },
    err: (text) => {
      stderr.write(text);
    },
    async prompt(question) {
      if (!interactive) return false;
      const rl = createInterface({ input: stdin, output: stdout, terminal: false });
      try {
        const answer = await rl.question(`${question} [y/N] `);
        return /^y(es)?$/i.test(answer.trim());
      } finally {
        rl.close();
      }
    },
    run(cmd, args, runOptions) {
      const shell = NEEDS_SHELL_ON_WINDOWS.has(cmd);
      if (shell) {
        const bad = args.find((arg) => !PLAIN_ARGUMENT.test(arg));
        if (bad !== undefined) {
          return Promise.reject(
            new Error(`websec refused to run ${cmd}: unsafe argument "${bad}".`),
          );
        }
      }
      return new Promise((resolve) => {
        execFile(
          cmd,
          args,
          {
            cwd: runOptions.cwd,
            timeout: runOptions.timeoutMs,
            maxBuffer: MAX_OUTPUT,
            windowsHide: true,
            shell: shell && process.platform === "win32",
            encoding: "utf8",
          },
          (error, out, errOut) => {
            const code = error === null ? 0 : typeof error.code === "number" ? error.code : 127;
            resolve({ code, stdout: out, stderr: errOut });
          },
        );
      });
    },
    fetch: globalThis.fetch.bind(globalThis),
  };
}
