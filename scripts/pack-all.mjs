/*
 * npm run pack:all
 *
 * Packs the four published packages into release-tarballs/ (gitignored),
 * for installing websec-kit into another project before it is on npm (see
 * docs/use-in-your-own-project.md). Build first: npm run build.
 * Nothing is published; old tarballs in the folder are replaced.
 */
import { mkdirSync, rmSync } from "node:fs";
import { basename, join } from "node:path";
import { ROOT, packAll } from "./pack-lib.mjs";

const destination = join(ROOT, "release-tarballs");
rmSync(destination, { recursive: true, force: true });
mkdirSync(destination);
for (const { name, file } of packAll(destination)) {
  console.log(`${name.padEnd(22)} release-tarballs/${basename(file)}`);
}
