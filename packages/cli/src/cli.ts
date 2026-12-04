import { Command, CommanderError, InvalidArgumentError } from "commander";
import { runAudit } from "./audit/audit";
import type { Deps } from "./deps";
import { CliError } from "./errors";
import { runInit } from "./init/init";
import { VERSION } from "./version";

/*
 * The `websec` command line. Commander parses the arguments; the commands
 * themselves are plain async functions that return an exit code:
 *   0 ok, 1 audit score below --fail-under, 2 usage or runtime error.
 */

function score(value: string): number {
  const n = Number(value);
  if (value.trim() === "" || !Number.isInteger(n) || n < 0 || n > 100) {
    throw new InvalidArgumentError("--fail-under must be a whole number from 0 to 100.");
  }
  return n;
}

function url(value: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new InvalidArgumentError("--url must be a full URL like http://localhost:3000.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new InvalidArgumentError("--url must start with http:// or https://.");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    // Not an InvalidArgumentError: commander would repeat the whole value
    // (password included) in its message. CliError passes through as is.
    throw new CliError(
      "--url must not contain a user name or password: they would end up in reports and CI logs.",
    );
  }
  return parsed.href;
}

export async function runCli(argv: readonly string[], deps: Deps): Promise<number> {
  let exitCode = 0;
  const program = new Command()
    .name("websec")
    .description("Set up websec-kit in an Express project, and audit a codebase or running site.")
    .version(VERSION)
    // Commander must not call process.exit itself: we return exit codes instead.
    .exitOverride()
    .configureOutput({
      writeOut: (s) => {
        deps.out(s);
      },
      writeErr: (s) => {
        deps.err(s);
      },
    })
    .showHelpAfterError("(run websec --help for usage)");

  program
    .command("init")
    .description(
      "add websec-kit to this project: install it, create security.config.js and .env.example",
    )
    .option("--dir <path>", "project folder (default: current folder)")
    .option("-y, --yes", "install without asking (existing files are never changed)", false)
    .option("--no-install", "don't install websec-kit")
    .action(async (options: { dir?: string; yes: boolean; install: boolean }) => {
      exitCode = await runInit(options, deps);
    });

  program
    .command("audit")
    .description("check a codebase (and optionally a running site) and print a score out of 100")
    .option("--dir <path>", "project folder to scan (default: current folder)")
    .option("--url <url>", "also check a running server you own, e.g. http://localhost:3000", url)
    .option("--json", "print machine-readable JSON only", false)
    .option("--fail-under <score>", "exit with code 1 when the score is below this (0-100)", score)
    .option("--no-burst", "skip the rate-limit check (it sends up to 150 requests)")
    .action(
      async (options: {
        dir?: string;
        url?: string;
        json: boolean;
        failUnder?: number;
        burst: boolean;
      }) => {
        exitCode = await runAudit(options, deps);
      },
    );

  try {
    await program.parseAsync([...argv], { from: "user" });
    return exitCode;
  } catch (error) {
    if (error instanceof CommanderError) {
      // --help and --version also arrive here, with exit code 0.
      return error.exitCode === 0 ? 0 : 2;
    }
    if (error instanceof CliError) {
      deps.err(`websec: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
}
