/*
 * Run it:
 *   npm run demo --workspace protected-app    local demo, development mode, no secrets needed
 *   npm start --workspace protected-app       strict mode: NODE_ENV=production and the secrets
 *                                             from the README must be set in the environment
 * PORT defaults to 3002.
 */
import { start } from "./start.js";

const demo = process.argv.includes("--demo");
const port = Number(process.env["PORT"] ?? 3002);
// --demo runs in development mode (websec-kit relaxes the secret and Secure-
// cookie rules for local http); it never changes what the routes do.
const env = demo ? { ...process.env, NODE_ENV: "development" } : process.env;

start({ port, env }).catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
