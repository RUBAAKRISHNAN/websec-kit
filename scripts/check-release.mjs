// Release checks for .github/workflows/release.yml. Plain Node, no network.
//
//   node scripts/check-release.mjs                       lockstep check (+ tag if REF_TYPE=tag)
//   node scripts/check-release.mjs --require-tag         must run on a v<version> tag
//   node scripts/check-release.mjs --require-npm-oidc    npm must support trusted publishing
//
// The tag name comes from the environment (REF_TYPE, REF_NAME), never from
// the command line, and is validated before use.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const args = new Set(process.argv.slice(2));
const fail = (message) => {
  process.stderr.write(`check-release: ${message}\n`);
  process.exit(1);
};

// 1. The four published packages share one version, and the CLI's VERSION
//    constant (what `websec init` installs) matches it.
const packages = ["core", "frontend", "express", "cli"].map((dir) => {
  const pkg = JSON.parse(readFileSync(join(root, "packages", dir, "package.json"), "utf8"));
  return { name: pkg.name, version: pkg.version, private: pkg.private === true };
});
const versions = new Set(packages.map((p) => p.version));
if (versions.size !== 1) {
  fail(`not in lockstep: ${packages.map((p) => `${p.name}@${p.version}`).join(", ")}`);
}
const [version] = versions;
const privatePkg = packages.find((p) => p.private);
if (privatePkg) fail(`${privatePkg.name} is private and can't be published`);
const cliVersion = /export const VERSION = "([^"]*)";/.exec(
  readFileSync(join(root, "packages", "cli", "src", "version.ts"), "utf8"),
)?.[1];
if (cliVersion !== version) {
  fail(`packages/cli/src/version.ts says ${String(cliVersion)}, packages say ${version}`);
}

// 2. On a tag, the tag must be exactly v<version>.
const refType = process.env["REF_TYPE"] ?? "";
const refName = process.env["REF_NAME"] ?? "";
if (refType === "tag" || args.has("--require-tag")) {
  if (refType !== "tag") fail("publishing only runs from a tag");
  if (!/^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(refName)) fail("the tag is not v<semver>");
  if (refName !== `v${version}`) fail(`tag ${refName} does not match package version ${version}`);
}

// 3. npm trusted publishing needs npm 11.5.1 or later.
if (args.has("--require-npm-oidc")) {
  const npmVersion = execFileSync("npm", ["--version"], { encoding: "utf8" }).trim();
  const [major = 0, minor = 0, patch = 0] = npmVersion.split(".").map(Number);
  const ok = major > 11 || (major === 11 && (minor > 5 || (minor === 5 && patch >= 1)));
  if (!ok) fail(`npm ${npmVersion} is too old for trusted publishing (needs 11.5.1+)`);
}

process.stdout.write(`check-release: ${packages.length} packages at ${version}, OK\n`);
