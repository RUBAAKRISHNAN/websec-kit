import { readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import type { Deps } from "../deps";
import { gitignoreCovers } from "../gitignore";
import { VERSION } from "../version";
import { createFile, fileState, replaceFile } from "./safeFs";
import { detectProject, type PackageManager, type ProjectInfo } from "./detect";
import {
  ENV_EXAMPLE,
  GITIGNORE_ENTRY,
  securityConfigSource,
  snippetLines,
  type ModuleStyle,
} from "./templates";

export interface InitOptions {
  dir?: string;
  /** Answer yes to the install question. Never overwrites or edits an existing file. */
  yes: boolean;
  /** false with --no-install. */
  install: boolean;
}

const INSTALL_TIMEOUT_MS = 5 * 60 * 1000;

/** Exact version, never a range: the name isn't published yet, so anyone could take it. */
function installCommand(pm: PackageManager): [string, string[]] {
  const spec = `websec-kit@${VERSION}`;
  switch (pm) {
    case "npm":
      return ["npm", ["install", "--save-exact", spec]];
    case "pnpm":
      return ["pnpm", ["add", "--save-exact", spec]];
    case "yarn":
    case "bun":
      return [pm, ["add", "--exact", spec]];
  }
}

/** `const app = express()` (any name, any of const/let/var), on its own line. */
const APP_CREATION =
  /^([ \t]*)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\(\s*\)\s*;?[ \t]*$/gm;

export async function runInit(options: InitOptions, deps: Deps): Promise<number> {
  const dir = resolve(deps.cwd, options.dir ?? ".");
  const info = detectProject(dir);
  const say = (line = "") => {
    deps.out(`${line}\n`);
  };
  let exitCode = 0;

  say(`websec init in ${dir}`);
  say(
    `  ${info.typescript ? "TypeScript" : "JavaScript"}, ${info.module === "esm" ? "ES modules" : "CommonJS"}, ${info.packageManager}${info.entry === undefined ? "" : `, entry ${info.entry}`}`,
  );
  if (!info.usesExpress) {
    say("  Warning: Express was not found in package.json. websec-kit is Express middleware.");
  }
  say();

  // 1. Install the exact lockstep version, only after showing the command.
  if (!info.hasWebsecKit) {
    const [cmd, args] = installCommand(info.packageManager);
    const shown = `${cmd} ${args.join(" ")}`;
    if (!options.install) {
      say(`Skipped installing websec-kit (--no-install). To install it: ${shown}`);
    } else if (
      options.yes ||
      (await deps.prompt(
        `Install websec-kit with "${shown}"? Note: websec-kit is not published to npm yet, so this only works with a registry or link that provides it.`,
      ))
    ) {
      const result = await deps.run(cmd, args, { cwd: dir, timeoutMs: INSTALL_TIMEOUT_MS });
      if (result.code === 0) say(`Installed websec-kit@${VERSION}.`);
      else {
        deps.err(
          `websec-kit install failed (exit ${String(result.code)}). Run "${shown}" yourself.\n`,
        );
        exitCode = 2;
      }
    } else {
      say(`Not installed. To install it later: ${shown}`);
    }
  }

  // 2. Files. New files are created; existing ones only change after a yes (never with --yes).
  const configFile = info.typescript ? "security.config.ts" : "security.config.js";
  const format = info.typescript ? "ts" : info.module;
  const results: string[] = [];
  const write = async (file: string, contents: string) => {
    const path = join(dir, file);
    const state = fileState(path);
    if (state === "missing") {
      createFile(path, contents);
      results.push(`created  ${file}`);
    } else if (state === "unsafe") {
      results.push(
        `kept     ${file} (it is a symlink or folder; websec never writes through those)`,
      );
    } else if (!options.yes && (await deps.prompt(`${file} already exists. Overwrite it?`))) {
      replaceFile(path, contents);
      results.push(`replaced ${file}`);
    } else {
      results.push(`kept     ${file} (already exists)`);
    }
  };
  await write(configFile, securityConfigSource(format));
  await write(".env.example", ENV_EXAMPLE);
  await ensureGitignore(dir, options, deps, results);

  say();
  for (const line of results) say(`  ${line}`);

  // 3. The lines that wire websec into the app.
  say();
  await addToApp(info, configFile, options, deps, say);
  return exitCode;
}

async function ensureGitignore(
  dir: string,
  options: InitOptions,
  deps: Deps,
  results: string[],
): Promise<void> {
  const path = join(dir, ".gitignore");
  const state = fileState(path);
  if (state === "missing") {
    createFile(path, GITIGNORE_ENTRY.trimStart());
    results.push("created  .gitignore (ignores .env)");
    return;
  }
  if (state === "unsafe") {
    results.push('kept     .gitignore (it is a symlink or folder). Make sure it ignores ".env".');
    return;
  }
  const current = readFileSync(path, "utf8");
  if (gitignoreCovers(current, ".env")) return;
  if (!options.yes && (await deps.prompt('.gitignore does not ignore .env. Add ".env" to it?'))) {
    replaceFile(path, current + GITIGNORE_ENTRY);
    results.push('updated  .gitignore (added ".env")');
  } else {
    results.push('kept     .gitignore. Add ".env" to .gitignore so secrets are never committed.');
  }
}

/** A relative import path from the entry file's folder, always starting with ./ or ../ */
function importPath(fromFile: string, toFile: string): string {
  const path = relative(dirname(fromFile), toFile).split(sep).join("/");
  const withDot = path.startsWith(".") ? path : `./${path}`;
  // TS files import the compiled .js name (works with NodeNext and bundlers).
  return withDot.replace(/\.ts$/, ".js");
}

async function addToApp(
  info: ProjectInfo,
  configFile: string,
  options: InitOptions,
  deps: Deps,
  say: (line?: string) => void,
): Promise<void> {
  const entryPath = info.entry === undefined ? undefined : join(info.dir, info.entry);
  const source = entryPath === undefined ? "" : readFileSync(entryPath, "utf8");
  const style: ModuleStyle =
    info.entry !== undefined && /\.cjs$/.test(info.entry)
      ? "cjs"
      : info.entry !== undefined && /\.(mjs|ts)$/.test(info.entry)
        ? "esm"
        : /\brequire\(/.test(source) && !/^\s*import\s/m.test(source)
          ? "cjs"
          : info.typescript
            ? "esm"
            : info.module;
  const configImport = importPath(info.entry ?? "index.js", configFile);
  const matches = [...source.matchAll(APP_CREATION)];
  const appMatch = matches.length === 1 ? matches[0] : undefined;
  // A CommonJS entry requiring an ES-module (or TS) config gets its default export.
  const lines = snippetLines(
    style,
    configImport,
    appMatch?.[2],
    info.typescript || info.module === "esm",
  );

  say("Add websec to your app (before your routes):");
  say();
  for (const line of lines.imports) say(`  ${line}`);
  say(`  ${lines.use}`);
  say();

  if (entryPath === undefined || info.entry === undefined) {
    say("No entry file found, so add these lines yourself.");
    return;
  }
  if (source.includes("websec-kit")) {
    say(`${info.entry} already uses websec-kit; nothing added.`);
    return;
  }
  if (appMatch === undefined) {
    say(
      `Couldn't find exactly one "const app = express()" in ${info.entry}, so add these lines yourself.`,
    );
    return;
  }
  if (options.yes) {
    say(
      `${info.entry} was not changed (--yes never edits existing files): add the lines yourself.`,
    );
    return;
  }
  if (!(await deps.prompt(`Add these lines to ${info.entry}?`))) {
    say(`${info.entry} was not changed.`);
    return;
  }

  // The app.use line goes right after the app is created, with the same indent.
  const indent = appMatch.at(1) ?? "";
  const afterApp = appMatch.index + appMatch[0].length;
  let updated = `${source.slice(0, afterApp)}\n${indent}${lines.use}${source.slice(afterApp)}`;
  // Imports go at the top, after a shebang or "use strict" line if there is one.
  const head = /^(?:#!.*\n)?(?:(["'])use strict\1;?\n)?/.exec(updated)?.[0] ?? "";
  updated = `${head}${lines.imports.join("\n")}\n${updated.slice(head.length)}`;
  replaceFile(entryPath, updated);
  say(`Updated ${info.entry}.`);
}
