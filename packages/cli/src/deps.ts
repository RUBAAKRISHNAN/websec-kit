import { execFile } from "node:child_process";
import { statSync } from "node:fs";
import path from "node:path";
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
  /**
   * Runs a program found on PATH, never one inside `cwd` (the scanned
   * project), and without a shell except for Windows .cmd scripts.
   */
  run(cmd: string, args: readonly string[], options: RunOptions): Promise<RunResult>;
  fetch: typeof fetch;
}

type Readable = NodeJS.ReadableStream & { isTTY?: boolean };
type Writable = NodeJS.WritableStream & { isTTY?: boolean };
type Env = Record<string, string | undefined>;

export interface RealDepsOptions {
  stdin: Readable;
  stdout: Writable;
  stderr: Writable;
  env: Env;
  cwd: string;
  platform: NodeJS.Platform;
}

/**
 * On Windows, npm, pnpm, yarn and npx are .cmd scripts, which only cmd.exe
 * can run. For those (on every platform, so behaviour is the same
 * everywhere) and for any .cmd/.bat file, each argument must be plain:
 * letters, digits and @ . / : = + - _ only, so nothing cmd.exe would
 * interpret can get through.
 */
const NEEDS_SHELL_ON_WINDOWS = new Set(["npm", "pnpm", "yarn", "npx"]);
const PLAIN_ARGUMENT = /^[\w@./:=+-]+$/;
/** The only Windows file types we start: real programs and cmd scripts. */
const WINDOWS_EXTENSIONS = [".exe", ".com", ".cmd", ".bat"];
const MAX_OUTPUT = 20 * 1024 * 1024;

/** Reads an environment variable; on Windows names are case-insensitive ("Path" vs "PATH"). */
function envValue(env: Env, name: string, platform: NodeJS.Platform): string | undefined {
  if (platform !== "win32") return env[name];
  const key = Object.keys(env).find((k) => k.toUpperCase() === name.toUpperCase());
  return key === undefined ? undefined : env[key];
}

function isInside(child: string, parent: string, platform: NodeJS.Platform): boolean {
  const p = platform === "win32" ? path.win32 : path.posix;
  // win32 relative() ignores case; an absolute result means another drive.
  const rel = p.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !p.isAbsolute(rel));
}

function isFile(file: string): boolean {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
}

/**
 * Finds `cmd` the way a shell would, minus the dangerous parts. A scanned
 * project is untrusted: on Windows both cmd.exe and Node's own lookup try
 * the CURRENT folder before PATH, so a project could ship its own
 * `npm.cmd` or `git.exe` and have `websec audit` run it. Here:
 * - relative PATH entries (".", "node_modules/.bin") are ignored;
 * - PATH entries inside the project folder are ignored;
 * - on Windows only .exe/.com/.cmd/.bat files from PATHEXT order count.
 * Returns an absolute path, or undefined when nothing safe was found.
 */
export function resolveExecutable(
  cmd: string,
  projectDir: string,
  env: Env,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  const p = platform === "win32" ? path.win32 : path.posix;
  // An absolute path (e.g. process.execPath) is the caller's explicit choice.
  if (p.isAbsolute(cmd)) return isFile(cmd) ? cmd : undefined;
  // "./x" or "dir/x" would be looked up relative to the project: never.
  if (cmd.includes("/") || cmd.includes("\\")) return undefined;

  const project = p.resolve(projectDir);
  const dirs = (envValue(env, "PATH", platform) ?? "")
    .split(platform === "win32" ? ";" : ":")
    .map((d) => d.trim().replace(/^"(.*)"$/, "$1"))
    .filter((d) => d !== "" && p.isAbsolute(d) && !isInside(p.resolve(d), project, platform));

  const extensions =
    platform === "win32"
      ? (envValue(env, "PATHEXT", platform) ?? ".COM;.EXE;.BAT;.CMD")
          .split(";")
          .map((e) => e.toLowerCase())
          .filter((e) => WINDOWS_EXTENSIONS.includes(e))
      : [""];
  const hasExtension =
    platform === "win32" && WINDOWS_EXTENSIONS.includes(p.extname(cmd).toLowerCase());

  for (const dir of dirs) {
    for (const ext of hasExtension ? [""] : extensions) {
      const candidate = p.join(dir, cmd + ext);
      if (isFile(candidate)) return candidate;
    }
  }
  return undefined;
}

export function realDeps(options: Partial<RealDepsOptions> = {}): Deps {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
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
      const resolved = resolveExecutable(cmd, runOptions.cwd, env, platform);
      if (resolved === undefined) {
        return Promise.resolve({
          code: 127,
          stdout: "",
          stderr: `${cmd}: not found on PATH (folders inside the project are not searched)`,
        });
      }
      const isScript = platform === "win32" && /\.(?:cmd|bat)$/i.test(resolved);
      if (isScript || NEEDS_SHELL_ON_WINDOWS.has(cmd)) {
        const bad = args.find((arg) => !PLAIN_ARGUMENT.test(arg));
        if (bad !== undefined) {
          return Promise.reject(
            new Error(`websec refused to run ${cmd}: unsafe argument "${bad}".`),
          );
        }
      }
      // A .cmd script runs through cmd.exe, named by its absolute path so it
      // isn't itself looked up in the project folder. The script's path is
      // quoted (it may contain spaces); its arguments were checked above.
      const comspec = cmdExePath(envValue(env, "SystemRoot", platform) ?? "C:\\Windows");
      return new Promise((resolve) => {
        // With a shell, Node 24 deprecates passing an args array (DEP0190:
        // they'd be concatenated unescaped). The script runs as ONE command
        // line instead; every argument passed PLAIN_ARGUMENT above, so none
        // contains spaces, quotes or shell characters.
        execFile(
          isScript ? [`"${resolved}"`, ...args].join(" ") : resolved,
          isScript ? [] : args,
          {
            cwd: runOptions.cwd,
            timeout: runOptions.timeoutMs,
            maxBuffer: MAX_OUTPUT,
            windowsHide: true,
            shell: isScript ? comspec : false,
            // Programs we start (npm.cmd starts "node") must not find
            // programs in the project folder either.
            env: { ...env, NoDefaultCurrentDirectoryInExePath: "1" },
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

/** cmd.exe's absolute path, from the (trusted) SystemRoot variable. */
function cmdExePath(systemRoot: string): string {
  return path.win32.join(systemRoot, "System32", "cmd.exe");
}
