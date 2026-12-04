// Release checks for .github/workflows/release.yml (the verify job).
// Plain Node, no network, no shell.
//
//   node scripts/check-release.mjs
//
// Always: the four published packages share one version (no pre-release),
// the CLI's VERSION constant matches it, none is private, and each has a
// real `repository` (npm provenance requires it to match the GitHub repo).
// On a tag (REF_TYPE=tag): the tag is exactly v<version>, the tagged commit
// is on origin/main, and `repository` matches GITHUB_REPOSITORY.
// The tag name comes from the environment and is validated before any use.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const fail = (message) => {
  process.stderr.write(`check-release: ${message}\n`);
  process.exit(1);
};

// 1. Lockstep versions, CLI constant, publishable packages.
const DIRS = ["core", "frontend", "express", "cli"];
const packages = DIRS.map((dir) => {
  const pkg = JSON.parse(readFileSync(join(root, "packages", dir, "package.json"), "utf8"));
  return { dir, ...pkg };
});
const versions = new Set(packages.map((p) => p.version));
if (versions.size !== 1) {
  fail(`not in lockstep: ${packages.map((p) => `${p.name}@${p.version}`).join(", ")}`);
}
const [version] = versions;
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  // A pre-release would become npm's "latest"; this workflow doesn't handle
  // dist-tags yet, so pre-releases are refused.
  fail(`version ${version} is not a plain x.y.z release`);
}
const privatePkg = packages.find((p) => p.private === true);
if (privatePkg) fail(`${privatePkg.name} is private and can't be published`);
const cliVersion = /export const VERSION = "([^"]*)";/.exec(
  readFileSync(join(root, "packages", "cli", "src", "version.ts"), "utf8"),
)?.[1];
if (cliVersion !== version) {
  fail(`packages/cli/src/version.ts says ${String(cliVersion)}, packages say ${version}`);
}

// 2. repository: present, no placeholder, pointing at the package's folder.
for (const p of packages) {
  const repo = p.repository;
  const url = typeof repo === "object" && repo !== null ? repo.url : undefined;
  if (typeof url !== "string" || !/^git\+https:\/\/github\.com\/[\w.-]+\/[\w.-]+\.git$/.test(url)) {
    fail(`${p.name}: repository.url must be git+https://github.com/<owner>/<repo>.git`);
  }
  if (url.includes("OWNER/REPO")) fail(`${p.name}: replace the OWNER/REPO placeholder`);
  if (repo.directory !== `packages/${p.dir}`) {
    fail(`${p.name}: repository.directory must be packages/${p.dir}`);
  }
}

// 3. On a tag: the right tag, on main, from the right repository.
const refType = process.env["REF_TYPE"] ?? "";
const refName = process.env["REF_NAME"] ?? "";
if (refType === "tag") {
  if (!/^v\d+\.\d+\.\d+$/.test(refName)) fail("the tag is not v<x.y.z>");
  if (refName !== `v${version}`) fail(`tag ${refName} does not match package version ${version}`);
  const sha = process.env["GITHUB_SHA"] ?? "";
  if (!/^[0-9a-f]{40}$/.test(sha)) fail("GITHUB_SHA is missing");
  try {
    // Exit code 0 only if the tagged commit is an ancestor of (or is) main.
    execFileSync("git", ["merge-base", "--is-ancestor", sha, "origin/main"], { stdio: "ignore" });
  } catch {
    fail(`the tagged commit ${sha} is not on main`);
  }
  const expected = `git+https://github.com/${process.env["GITHUB_REPOSITORY"] ?? ""}.git`;
  for (const p of packages) {
    if (p.repository.url !== expected) {
      fail(`${p.name}: repository.url ${p.repository.url} is not ${expected}`);
    }
  }
}

process.stdout.write(`check-release: ${packages.length} packages at ${version}, OK\n`);
