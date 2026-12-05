import { execFile } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp } from "vulnerable-app";
import { start } from "vulnerable-app/start";

/*
 * Safety rules for the demo apps, especially the deliberately vulnerable
 * one: it can only run on loopback, never in production, carries a warning
 * everywhere, and never ends up in a published package.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const BANNER = "INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.";
const quiet = () => undefined;
const run = promisify(execFile);

describe("vulnerable-app safety", () => {
  it("refuses to start with NODE_ENV=production", async () => {
    await expect(start({ env: { NODE_ENV: "production" }, log: quiet })).rejects.toThrow(
      /refuses to start with NODE_ENV=production/,
    );
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("refuses NODE_ENV=production in the real environment even if a test env is passed", async () => {
    vi.stubEnv("NODE_ENV", "production");
    await expect(start({ env: {}, log: quiet })).rejects.toThrow(
      /refuses to start with NODE_ENV=production/,
    );
  });

  it("refuses to build the app at all with NODE_ENV=production (createApp is exported)", async () => {
    vi.stubEnv("NODE_ENV", "production");
    await expect(createApp()).rejects.toThrow(/refuses to start with NODE_ENV=production/);
  });

  it.each(["0.0.0.0", "::", "::1", "192.168.1.10", "example.com"])(
    "refuses host %s",
    async (host) => {
      await expect(start({ host, env: {}, log: quiet })).rejects.toThrow(
        /only listens on 127\.0\.0\.1/,
      );
    },
  );

  it("listens on 127.0.0.1 and prints the banner", async () => {
    const printed: string[] = [];
    const app = await start({ env: {}, log: (t) => printed.push(t) });
    try {
      expect(app.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
      expect(printed.join("")).toContain(BANNER);
    } finally {
      await app.close();
    }
  });

  it("has the banner at the top of every source file and the README", () => {
    const dir = join(root, "examples", "vulnerable-app");
    const sources = readdirSync(join(dir, "src")).map((f) => join(dir, "src", f));
    expect(sources.length).toBeGreaterThan(3);
    for (const file of sources) {
      const firstLine = readFileSync(file, "utf8").split("\n", 1)[0];
      expect(firstLine, file).toContain(BANNER);
    }
    expect(
      readFileSync(join(dir, "README.md"), "utf8").split("\n").slice(0, 4).join("\n"),
    ).toContain(BANNER);
  });

  it("makes no network calls of its own (no fetch, http requests or sockets in its code)", () => {
    const dir = join(root, "examples", "vulnerable-app", "src");
    for (const file of readdirSync(dir)) {
      const code = readFileSync(join(dir, file), "utf8");
      expect(code, file).not.toMatch(
        /\bfetch\(|\bhttps?\.(?:get|request)\(|node:net|node:dgram|node:tls/,
      );
    }
  });
});

describe("demo apps are never published", () => {
  it("every examples/* package is private", () => {
    for (const name of readdirSync(join(root, "examples"))) {
      const manifest = JSON.parse(
        readFileSync(join(root, "examples", name, "package.json"), "utf8"),
      ) as { private?: boolean };
      expect(manifest.private, name).toBe(true);
    }
  });

  /** npm's own CLI script, run with node directly (no shell, nothing downloaded). */
  function npmCli(): string {
    const candidates = [
      process.env["npm_execpath"],
      join(dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js"),
      join(dirname(process.execPath), "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
    ];
    const found = candidates.find((c) => c !== undefined && c.endsWith(".js") && existsSync(c));
    if (found === undefined) throw new Error("npm-cli.js not found next to node");
    return found;
  }

  it.each(["websec-kit", "@websec-kit/core", "@websec-kit/frontend", "@websec-kit/cli"])(
    "npm pack --dry-run of %s contains no example, test-app or test files",
    async (workspace) => {
      const { stdout: output } = await run(
        process.execPath,
        [npmCli(), "pack", "--dry-run", "--json", "--ignore-scripts", `--workspace=${workspace}`],
        { cwd: root, maxBuffer: 10 * 1024 * 1024 },
      );
      const [result] = JSON.parse(output) as [{ name: string; files: { path: string }[] }];
      expect(result.name).toBe(workspace);
      const paths = result.files.map((f) => f.path);
      expect(paths.length).toBeGreaterThan(0);
      for (const path of paths) {
        expect(path).not.toMatch(/examples|vulnerable|protected-app|websec-demo|(?:^|\/)tests?\//);
      }
    },
  );
});
