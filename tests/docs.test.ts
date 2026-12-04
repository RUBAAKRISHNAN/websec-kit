import { spawn } from "node:child_process";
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
  ...["express", "frontend", "cli"].map((dir) => join(root, "packages", dir, "README.md")),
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

describe("public API", () => {
  it("documents every runtime export of websec-kit and every websec.* helper", () => {
    const express = require("websec-kit") as Record<string, unknown> & { websec: object };
    const names = [
      ...Object.keys(express).filter((name) => name !== "default"),
      ...Object.keys(express.websec).map((name) => `websec.${name}`),
    ];
    const missing = names.filter((name) => !allDocs.includes(`\`${name}`));
    expect(missing).toEqual([]);
  });

  it("documents every export of @websec-kit/frontend", () => {
    const frontend = require("@websec-kit/frontend") as Record<string, unknown>;
    const missing = Object.keys(frontend).filter((name) => !allDocs.includes(`\`${name}`));
    expect(missing).toEqual([]);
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
  const CLAIM = /\b(unhackable|bulletproof|100\s?% secure|fully secure|completely secure)\b/i;
  it.each(docFiles.map((f) => [f.slice(root.length + 1), f]))(
    "%s never claims complete security",
    (_name, file) => {
      const sentences = readFileSync(file, "utf8").split(/(?<=[.!?])\s+|\n\n/);
      const claims = sentences.filter(
        (s) => CLAIM.test(s) && !/\b(not|no|never|nothing|cannot)\b/i.test(s),
      );
      expect(claims).toEqual([]);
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
    const body = source.slice(source.indexOf("const steps"), source.indexOf("// 9 = your routes"));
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
