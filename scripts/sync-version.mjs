// Runs after `changeset version` (npm run version): copies the new lockstep
// version into packages/cli/src/version.ts, which `websec init` uses to
// install the exactly matching websec-kit. Fails if the four published
// packages ever disagree. Plain Node, no dependencies, no network.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const PACKAGES = ["core", "frontend", "express", "cli"];

const versions = PACKAGES.map((dir) => {
  const pkg = JSON.parse(readFileSync(join(root, "packages", dir, "package.json"), "utf8"));
  return { name: pkg.name, version: pkg.version };
});
const unique = [...new Set(versions.map((v) => v.version))];
if (unique.length !== 1) {
  process.stderr.write(
    `Packages are not in lockstep: ${versions.map((v) => `${v.name}@${v.version}`).join(", ")}\n`,
  );
  process.exit(1);
}
const [version] = unique;
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  process.stderr.write(`Unexpected version "${version}"\n`);
  process.exit(1);
}

const file = join(root, "packages", "cli", "src", "version.ts");
const before = readFileSync(file, "utf8");
const after = before.replace(
  /export const VERSION = "[^"]*";/,
  `export const VERSION = "${version}";`,
);
if (!after.includes(`export const VERSION = "${version}";`)) {
  process.stderr.write(`Could not find the VERSION constant in ${file}\n`);
  process.exit(1);
}
writeFileSync(file, after);
process.stdout.write(`All packages at ${version}; packages/cli/src/version.ts updated.\n`);
