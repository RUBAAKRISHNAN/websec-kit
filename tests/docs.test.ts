import { spawn, spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/*
 * Keeps the documentation true to the code (README.md, docs/ and the
 * package READMEs):
 * every config option and every public export is documented, every relative
 * link resolves, the README quick start really runs, nothing overclaims,
 * and the middleware-order diagram matches the code.
 *
 * Reads the BUILT packages (dist), like a user would: `npm run check` builds
 * before it tests.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const require = createRequire(join(root, "package.json"));
const readme = readFileSync(join(root, "README.md"), "utf8");
const docFiles = [
  join(root, "README.md"),
  ...readdirSync(join(root, "docs"))
    .filter((f) => f.endsWith(".md"))
    .map((f) => join(root, "docs", f)),
  ...["core", "express", "frontend", "cli"].map((dir) => join(root, "packages", dir, "README.md")),
];
const allDocs = docFiles.map((f) => readFileSync(f, "utf8")).join("\n");

/** The part of the README under one "## " heading (up to the next one). */
function section(heading: string): string {
  const start = readme.indexOf(`\n## ${heading}\n`);
  if (start < 0) return "";
  const end = readme.indexOf("\n## ", start + 1);
  return readme.slice(start, end < 0 ? undefined : end);
}

// ---------------------------------------------------------------- config

interface ZodLike {
  _zod: {
    def: { type: string; innerType?: ZodLike; in?: ZodLike; shape?: Record<string, ZodLike> };
  };
}
const WRAPPERS = new Set([
  "optional",
  "default",
  "nullable",
  "readonly",
  "prefault",
  "nonoptional",
]);

/** Every option path in the zod schema (objects are walked, the rest are leaves). */
function schemaPaths(node: ZodLike, prefix = ""): string[] {
  let current = node;
  while (WRAPPERS.has(current._zod.def.type) && current._zod.def.innerType) {
    current = current._zod.def.innerType;
  }
  const def = current._zod.def;
  if (def.type === "pipe" && def.in) return schemaPaths(def.in, prefix);
  if (def.type === "object" && def.shape) {
    return Object.entries(def.shape).flatMap(([key, child]) =>
      schemaPaths(child, prefix === "" ? key : `${prefix}.${key}`),
    );
  }
  return [prefix];
}

/** Every leaf path of the defaults (adds the default CSP directives). */
function defaultPaths(value: unknown, prefix = ""): string[] {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return [prefix];
  return Object.entries(value).flatMap(([key, child]) =>
    defaultPaths(child, prefix === "" ? key : `${prefix}.${key}`),
  );
}

describe("config reference", () => {
  const core = require("@websec-kit/core") as { websecConfigSchema: ZodLike; defaults: unknown };
  const paths = [
    ...new Set([...schemaPaths(core.websecConfigSchema), ...defaultPaths(core.defaults)]),
  ];
  const reference = section("Configuration reference");

  it("finds the options (sanity check of the walker)", () => {
    expect(paths.length).toBeGreaterThan(80);
    expect(paths).toContain("rateLimit.authRoutes.limit");
    expect(paths).toContain("jwt.issuer"); // optional, not in the defaults
    expect(paths).toContain("headers.contentSecurityPolicy.directives.scriptSrc");
  });

  it("documents every option in the README", () => {
    const missing = paths.filter((path) => !reference.includes(`\`${path}\``));
    expect(missing).toEqual([]);
  });
});

// ---------------------------------------------------------------- exports

const express = require("websec-kit") as Record<string, unknown> & { websec: object };
const frontend = require("@websec-kit/frontend") as Record<string, unknown>;

/** True if the name is written as code on its own: `name` or `name(...)` (not a longer name). */
const documents = (text: string, name: string) =>
  text.includes(`\`${name}\``) || text.includes(`\`${name}(`);

describe("public API", () => {
  it("documents every runtime export of websec-kit and every websec.* helper", () => {
    const names = [
      ...Object.keys(express).filter((name) => name !== "default"),
      ...Object.keys(express.websec).map((name) => `websec.${name}`),
    ];
    const missing = names.filter((name) => !documents(allDocs, name));
    expect(missing).toEqual([]);
  });

  it("documents every export of @websec-kit/frontend", () => {
    const missing = Object.keys(frontend).filter((name) => !documents(allDocs, name));
    expect(missing).toEqual([]);
  });

  it("lists nothing in the README's API section that doesn't exist", () => {
    const real = new Set([
      ...Object.keys(express),
      ...Object.keys(express.websec).map((name) => `websec.${name}`),
      ...Object.keys(frontend),
    ]);
    const listed = [...section("API at a glance").matchAll(/`([\w.]+)`/g)].map((m) => m[1] ?? "");
    expect(listed.length).toBeGreaterThan(20);
    // (Package names are written in backticks too.)
    const packages = new Set(["websec-kit", "@websec-kit/frontend"]);
    expect(listed.filter((name) => !real.has(name) && !packages.has(name))).toEqual([]);
  });

  it("documents both CLI commands", () => {
    expect(allDocs).toContain("websec init");
    expect(allDocs).toContain("websec audit");
  });
});

// ---------------------------------------------------------------- links

describe("links", () => {
  it.each(docFiles.map((f) => [f.slice(root.length + 1), f]))(
    "every relative link in %s points to a file that exists",
    (_name, file) => {
      const text = readFileSync(file, "utf8");
      const broken = [...text.matchAll(/\]\(([^)\s]+)\)/g)]
        .map((m) => m[1] ?? "")
        .filter((target) => !/^(https?:|mailto:|#)/.test(target))
        .map((target) => target.split("#")[0] ?? "")
        .filter((target) => !existsSync(resolve(dirname(file), decodeURIComponent(target))));
      expect(broken).toEqual([]);
    },
  );
});

// ---------------------------------------------------------------- honesty

describe("no overclaiming", () => {
  const CLAIM =
    /\b(unhackable|bulletproof|100\s?% secure|fully secure|completely secure|totally secure|prevents all|blocks all|stops all|guarantee[sd]?|complete protection|impossible to hack)\b/gi;
  /** A negation shortly before the claim ("does not make an application unhackable"). */
  const NEGATED = /\b(not|never|no|nor|cannot|isn't|doesn't|won't)\b(\W+\w+){0,5}\W*$/i;

  /**
   * Every claim that isn't directly negated. Paragraphs are re-joined (a
   * sentence may wrap over lines) and split into sentences; table rows are
   * checked one by one, so one "no" elsewhere in a table exempts nothing.
   */
  const claimsIn = (text: string): string[] =>
    text
      .split(/\n\s*\n/)
      .flatMap((paragraph) =>
        paragraph.trimStart().startsWith("|")
          ? paragraph.split("\n")
          : paragraph.replaceAll("\n", " ").split(/(?<=[.!?])\s+/),
      )
      .flatMap((line) =>
        [...line.matchAll(CLAIM)]
          .filter((m) => !NEGATED.test(line.slice(0, m.index)))
          .map(() => line),
      );

  it("catches a claim and accepts a negated one (checker self-test)", () => {
    expect(claimsIn("websec-kit is unhackable, no setup needed.")).toHaveLength(1);
    expect(claimsIn("| a | no | b |\n| It prevents all attacks |")).toHaveLength(1);
    expect(claimsIn("It does not make an application unhackable.")).toEqual([]);
  });

  it.each(docFiles.map((f) => [f.slice(root.length + 1), f]))(
    "%s never claims complete security",
    (_name, file) => {
      expect(claimsIn(readFileSync(file, "utf8"))).toEqual([]);
    },
  );
});

// ---------------------------------------------------------------- order

/** The order steps are mounted in, and the words the README uses for each. */
const STEPS: [fn: string, readmeWord: string][] = [
  ["createRequestContext", "Request context"],
  ["createSecurityHeaders", "Security headers"],
  ["createCorsPolicy", "CORS"],
  ["createGlobalRateLimit", "Global rate limit"],
  ["createBodyParsers", "Body parsers"],
  ["createCookieParser", "Cookie parser"],
  ["createPrototypeKeyBlocker", "Prototype keys"],
  ["createParameterPollution", "Parameter pollution"],
  ["createNoSqlKeyBlocker", "NoSQL"],
  ["createHtmlSanitizer", "HTML sanitizer"],
  ["csrf.middleware", "CSRF"],
];

/** True if every needle appears in the text, in this order. */
const inOrder = (text: string, needles: string[]) => {
  let at = 0;
  for (const needle of needles) {
    const found = text.indexOf(needle, at);
    if (found < 0) return false;
    at = found + needle.length;
  }
  return true;
};

describe("middleware order diagram", () => {
  it("the code mounts the steps in this order (else update STEPS and the README)", () => {
    const source = readFileSync(join(root, "packages", "express", "src", "instance.ts"), "utf8");
    const start = source.indexOf("const steps");
    const end = source.indexOf("// 9 = your routes");
    expect(start, "marker 'const steps' not found").toBeGreaterThan(0);
    expect(end, "marker '// 9 = your routes' not found").toBeGreaterThan(start);
    const body = source.slice(start, end);
    // Step 1 is in the array literal; every other step is one push. A new
    // step means a new push, which must also be added to STEPS and the README.
    expect(body.match(/steps\.push\(/g)).toHaveLength(STEPS.length - 1);
    expect(
      inOrder(
        body,
        STEPS.map(([fn]) => fn),
      ),
    ).toBe(true);
  });

  it("the README diagram shows the same order, then routes, then the error handlers", () => {
    const diagram = /```mermaid\n([\s\S]*?)```/.exec(section("Middleware order"))?.[1] ?? "";
    expect(diagram).not.toBe("");
    expect(
      inOrder(diagram, [
        ...STEPS.map(([, word]) => word),
        "Your routes",
        "notFound",
        "errorHandler",
      ]),
    ).toBe(true);
  });
});

// ---------------------------------------------------------------- quick start

describe("README quick start", () => {
  const code = /```js\n([\s\S]*?)```/.exec(section("Quick start"))?.[1] ?? "";

  it("has the three lines from the spec", () => {
    expect(code).toContain('const { websec } = require("websec-kit");');
    expect(code).toContain("app.use(websec());");
    expect(code).toContain("app.listen(3000);");
  });

  it("really runs: starts, and answers with security headers", async () => {
    // Same code, on a free loopback port that it prints (instead of 3000).
    const script = code.replace(
      "app.listen(3000);",
      'const server = app.listen(0, "127.0.0.1", () => console.log("PORT=" + server.address().port));',
    );
    const child = spawn(process.execPath, ["-e", script], {
      cwd: root,
      env: { ...process.env, NODE_ENV: "development" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    try {
      const port = await new Promise<string>((resolvePort, reject) => {
        let out = "";
        const timer = setTimeout(() => {
          reject(new Error(`no port in time: ${out}`));
        }, 15_000);
        child.stdout.on("data", (chunk: Buffer) => {
          out += chunk.toString();
          const match = /PORT=(\d+)/.exec(out);
          if (match?.[1]) {
            clearTimeout(timer);
            resolvePort(match[1]);
          }
        });
        child.stderr.on("data", (chunk: Buffer) => (out += chunk.toString()));
        child.on("exit", (status) => {
          reject(new Error(`exited ${String(status)}: ${out}`));
        });
      });
      const response = await fetch(`http://127.0.0.1:${port}/`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-security-policy")).toContain("default-src 'self'");
      expect(response.headers.get("x-content-type-options")).toBe("nosniff");
      expect(response.headers.get("x-powered-by")).toBeNull();
    } finally {
      child.kill();
    }
  }, 20_000);
});

describe("README quick start: fail closed", () => {
  it("throws at startup without NODE_ENV and secrets, as the README says", () => {
    const code = /```js\n([\s\S]*?)```/.exec(section("Quick start"))?.[1] ?? "";
    expect(code).toContain("app.use(websec());");
    const env = { ...process.env };
    for (const name of ["NODE_ENV", "SESSION_SECRET", "CSRF_SECRET", "JWT_SECRET"]) {
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- building a clean child env
      delete env[name];
    }
    // The unchanged snippet: it must exit with an error before it ever listens.
    const result = spawnSync(process.execPath, ["-e", code], {
      cwd: root,
      env,
      encoding: "utf8",
      timeout: 15_000,
    });
    expect(result.status).not.toBe(0);
    expect(result.status).not.toBeNull(); // null = killed by the timeout (it kept running)
    expect(result.stderr).toContain("SESSION_SECRET");
  }, 20_000);
});

// ---------------------------------------------------------------- copies

/** The rows of the first Markdown table in the text, cells trimmed. */
function firstTable(text: string): string[][] {
  const lines = text.split("\n");
  const start = lines.findIndex((line) => line.trim().startsWith("|"));
  const rows: string[][] = [];
  for (const line of lines.slice(start)) {
    if (!line.trim().startsWith("|")) break;
    if (/^\|[\s|:-]+\|$/.test(line.trim())) continue; // the --- separator row
    rows.push(
      line
        .trim()
        .slice(1, -1)
        .split("|")
        .map((cell) => cell.trim()),
    );
  }
  return rows;
}

describe("copies and lists stay complete", () => {
  it("the README results table is exactly the one in docs/results.md", () => {
    const results = readFileSync(join(root, "docs", "results.md"), "utf8");
    const original = firstTable(results);
    expect(original.length).toBeGreaterThan(3);
    expect(firstTable(section("Results: the demo apps before and after"))).toEqual(original);
  });

  it("credits every runtime dependency of the four packages", () => {
    const credits = section("Credits");
    const deps = ["core", "express", "frontend", "cli"].flatMap((dir) => {
      const pkg = JSON.parse(readFileSync(join(root, "packages", dir, "package.json"), "utf8")) as {
        dependencies?: Record<string, string>;
      };
      return Object.keys(pkg.dependencies ?? {}).filter((name) => !name.startsWith("@websec-kit/"));
    });
    expect(deps.length).toBeGreaterThan(10);
    const missing = [...new Set(deps)].filter(
      (name) => !credits.toLowerCase().includes(`[${name.toLowerCase()}]`),
    );
    expect(missing).toEqual([]);
  });

  it("interview-notes explains every source module", () => {
    const notes = readFileSync(join(root, "docs", "interview-notes.md"), "utf8");
    const missing: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) walk(path);
        else if (entry.name.endsWith(".ts")) {
          // Named by file (`sanitize.ts`) or by path inside the package (`audit/static/secrets.ts`).
          const inPackage = path.slice(path.indexOf("src") + 4).replaceAll("\\", "/");
          if (!notes.includes(`\`${inPackage}\``) && !notes.includes(`\`${entry.name}\``)) {
            missing.push(path.slice(root.length + 1));
          }
        }
      }
    };
    for (const dir of ["core", "express", "frontend", "cli"])
      walk(join(root, "packages", dir, "src"));
    expect(missing).toEqual([]);
  });
});
