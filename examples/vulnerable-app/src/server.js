// INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.
//
// Run it with: npm start --workspace vulnerable-app   (PORT defaults to 3001)

import { start } from "./start.js";

const port = Number(process.env["PORT"] ?? 3001);
start({ port }).catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
