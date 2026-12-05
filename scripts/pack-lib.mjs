/*
 * Shared helpers for packing the four published packages and reading the
 * resulting tarballs, used by:
 *   - tests/packages.test.ts      (tarball contents, metadata, privacy)
 *   - scripts/pack-all.mjs        (npm run pack:all)
 *   - scripts/verify-install.mjs  (npm run verify:install)
 *
 * Nothing here publishes: `npm pack` only writes a .tgz file locally.
 * Plain Node, no dependencies (the tar reader below is ~30 lines).
 */
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

/** The repository root. */
export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** The published packages: directory under packages/ and npm name. */
export const PACKAGES = /** @type {const} */ ([
  { dir: "core", name: "@websec-kit/core" },
  { dir: "express", name: "websec-kit" },
  { dir: "frontend", name: "@websec-kit/frontend" },
  { dir: "cli", name: "@websec-kit/cli" },
]);

/**
 * Finds npm's own CLI script, so npm runs as `node npm-cli.js` (no shell,
 * no npm.cmd lookup on Windows, never npx).
 * @returns {string}
 */
export function npmCli() {
  const candidates = [
    process.env["npm_execpath"],
    join(dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js"),
    join(dirname(process.execPath), "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
  ];
  const found = candidates.find(
    (path) => path !== undefined && path.endsWith("npm-cli.js") && existsSync(path),
  );
  if (found === undefined) throw new Error("npm-cli.js not found next to node");
  return found;
}

/**
 * Runs npm with the given arguments and returns stdout. Throws with npm's
 * stderr when it fails.
 * @param {string[]} args
 * @param {{ cwd?: string, env?: NodeJS.ProcessEnv }} [options]
 * @returns {string}
 */
export function npm(args, options = {}) {
  const result = spawnSync(process.execPath, [npmCli(), ...args], {
    cwd: options.cwd ?? ROOT,
    env: options.env ?? process.env,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.status !== 0) {
    throw new Error(`npm ${args.join(" ")} failed (${String(result.status)}):\n${result.stderr}`);
  }
  return result.stdout;
}

/**
 * Packs every published package into `destination` (which must exist).
 * The packages must be built first (`npm run build`).
 * @param {string} destination
 * @returns {{ dir: string, name: string, file: string }[]} absolute .tgz paths
 */
export function packAll(destination) {
  return PACKAGES.map((pkg) => {
    const out = npm([
      "pack",
      "--json",
      "--loglevel=error",
      "--pack-destination",
      destination,
      "--workspace",
      `packages/${pkg.dir}`,
    ]);
    const [info] = /** @type {{ filename: string }[]} */ (JSON.parse(out));
    if (info === undefined) throw new Error(`npm pack printed nothing for ${pkg.name}`);
    return { ...pkg, file: join(destination, info.filename) };
  });
}

/**
 * Reads a .tgz made by npm pack into a map of path -> contents. A minimal
 * ustar reader: 512-byte headers, octal sizes, data padded to 512 bytes.
 * pax extended headers ("x"/"g") are skipped; npm's paths are short.
 * @param {string} file
 * @returns {Map<string, Buffer>}
 */
export function readTarball(file) {
  const tar = gunzipSync(readFileSync(file));
  /** @type {Map<string, Buffer>} */
  const files = new Map();
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break; // end-of-archive block
    const text = (/** @type {number} */ start, /** @type {number} */ length) =>
      header
        .subarray(start, start + length)
        .toString("utf8")
        .replace(/\0.*$/s, "");
    const size = parseInt(text(124, 12).trim() || "0", 8);
    const type = text(156, 1);
    const prefix = text(345, 155);
    const name = prefix === "" ? text(0, 100) : `${prefix}/${text(0, 100)}`;
    const dataStart = offset + 512;
    if (type === "0" || type === "") {
      files.set(name, Buffer.from(tar.subarray(dataStart, dataStart + size)));
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return files;
}
