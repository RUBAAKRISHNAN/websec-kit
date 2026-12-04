import { runCli } from "./cli";
import { realDeps } from "./deps";

// The `websec` executable: real stdin/stdout, real programs, real network.
runCli(process.argv.slice(2), realDeps()).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    // A bug, not a user mistake: show the details.
    console.error(error);
    process.exitCode = 2;
  },
);
