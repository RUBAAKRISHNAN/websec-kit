import { describe, expect, it } from "vitest";
import { scanProject } from "../src/audit/files";
import { runLiveChecks } from "../src/audit/live/live";
import { checkEval } from "../src/audit/static/evalUse";
import { checkSecrets } from "../src/audit/static/secrets";
import { checkSqlStrings } from "../src/audit/static/sqlStrings";
import { project } from "./helpers";

/*
 * Regression tests for the Phase 4 review of the audit heuristics. Fake
 * secrets are assembled at runtime so this file contains none.
 */

const FAKE = {
  aws: "AKIA" + "Z".repeat(16),
  stripe: "sk_" + "live_" + "c3".repeat(12),
  generic: "Pr0d" + "JwtSecret#2026",
};
const scan = (files: Record<string, string>) => scanProject(project(files));
const locations = (r: { findings: { location?: string }[] }) => r.findings.map((f) => f.location);

describe("hardcoded secrets: review gaps", () => {
  it("checks key formats on process.env lines too, and finds env fallbacks", () => {
    const result = checkSecrets(
      scan({
        "config.js": [
          `const aws = process.env.AWS_KEY ?? "${FAKE.aws}";`,
          `const jwtSecret = process.env.JWT_SECRET || "${FAKE.generic}";`,
          `const port = process.env.PORT || "3000-default-port";`,
          `const secret = process.env.SESSION_SECRET;`,
        ].join("\n"),
      }),
    );
    expect(locations(result)).toEqual(["config.js:1", "config.js:2"]);
  });

  it("checks Dockerfiles and .env templates for real key formats only", () => {
    const result = checkSecrets(
      scan({
        Dockerfile: `FROM node:22\nENV STRIPE_KEY=${FAKE.stripe}\nENV DB_PASSWORD=placeholder-password-x\n`,
        ".env.example": `AWS_ACCESS_KEY_ID=${FAKE.aws}\nJWT_SECRET=generate-a-long-random-value\n`,
        ".env": `AWS_ACCESS_KEY_ID=${FAKE.aws}\n`,
      }),
    );
    expect(locations(result).sort()).toEqual([".env.example:1", "Dockerfile:2"]);
  });

  it("skips prose and URLs assigned to secret-sounding names", () => {
    const result = checkSecrets(
      scan({
        "messages.js": [
          `const passwordHelp = "Your password must be long";`,
          `const tokenUrl = "https://auth.example.com/oauth/token";`,
        ].join("\n"),
      }),
    );
    expect(result.findings).toEqual([]);
  });
});

describe("string-built SQL: review gaps", () => {
  it('sees a \' inside a "..." string joined with +', () => {
    const result = checkSqlStrings(
      scan({
        "db.js": [
          `db.all("SELECT * FROM users WHERE name = '" + req.query.name + "'");`,
          `db.all('UPDATE t SET a = "' + a + '"');`,
          `db.all("SELECT * FROM users WHERE name = ?", [name]);`,
        ].join("\n"),
      }),
    );
    expect(locations(result)).toEqual(["db.js:1", "db.js:2"]);
  });

  it("finds multi-line template literals, reported where they start", () => {
    const result = checkSqlStrings(
      scan({
        "repo.ts": [
          "const id = 1;",
          "await db.query(`",
          "  SELECT *",
          "  FROM orders",
          "  WHERE user_id = ${userId}",
          "`);",
          "const msg = `Selected ${n} rows from the list`;",
          "// const old = `DELETE FROM x WHERE id = ${id}`;",
        ].join("\n"),
      }),
    );
    expect(locations(result)).toEqual(["repo.ts:2"]);
  });
});

describe("eval: review gaps", () => {
  it("finds global eval and node:vm", () => {
    const result = checkEval(
      scan({
        "run.js": [
          "globalThis.eval(code);",
          "window.eval(code);",
          "vm.runInNewContext(code, {});",
          "runInThisContext(code);",
          "const s = new vm.Script(code);",
          "evaluate(code);",
          "obj.myeval(code);",
        ].join("\n"),
      }),
    );
    expect(locations(result)).toEqual(["run.js:1", "run.js:2", "run.js:3", "run.js:4", "run.js:5"]);
  });
});

describe("live checks: review gaps", () => {
  /** Answers by exact URL; anything else fails like an unreachable host. */
  const fakeFetch =
    (table: Record<string, () => Response>): typeof fetch =>
    (input: string | URL | Request) => {
      const url = input instanceof Request ? input.url : String(input);
      const answer = table[url];
      return answer === undefined
        ? Promise.reject(new TypeError("fetch failed"))
        : Promise.resolve(answer());
    };
  const good = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  };
  const ids = (r: { findings: { id: string }[] }) => r.findings.map((f) => f.id);

  it("flags a CSP with neither script-src nor default-src", async () => {
    const result = await runLiveChecks("http://localhost:3000/", {
      burst: false,
      fetch: fakeFetch({
        "http://localhost:3000/": () =>
          new Response("ok", {
            headers: { ...good, "content-security-policy": "frame-ancestors 'none'" },
          }),
      }),
    });
    expect(ids(result)).toContain("csp-weak");
  });

  it("wants HSTS of at least 180 days", async () => {
    const run = (hsts: string) =>
      runLiveChecks("https://shop.example/", {
        burst: false,
        fetch: fakeFetch({
          "https://shop.example/": () =>
            new Response("ok", { headers: { ...good, "strict-transport-security": hsts } }),
          "http://shop.example/": () =>
            new Response(null, { status: 301, headers: { location: "https://shop.example/" } }),
        }),
      });
    expect(ids(await run("max-age=2592000"))).toContain("hsts-missing"); // 30 days
    expect(ids(await run("max-age=15552000"))).not.toContain("hsts-missing");
  });

  it("follows same-origin redirects for the home page", async () => {
    const result = await runLiveChecks("http://localhost:3000/", {
      burst: false,
      fetch: fakeFetch({
        "http://localhost:3000/": () =>
          new Response(null, { status: 302, headers: { location: "/login" } }),
        "http://localhost:3000/login": () => new Response("login", { headers: good }),
      }),
    });
    expect(result.findings).toEqual([]);
  });

  it("notes a redirect to another origin instead of following it", async () => {
    const result = await runLiveChecks("http://localhost:3000/", {
      burst: false,
      fetch: fakeFetch({
        "http://localhost:3000/": () =>
          new Response(null, {
            status: 302,
            headers: { ...good, location: "https://login.other.example/" },
          }),
      }),
    });
    expect(result.skipped.map((s) => s.id)).toContain("redirect");
  });

  it("stops after 5 redirects", async () => {
    const result = await runLiveChecks("http://localhost:3000/", {
      burst: false,
      fetch: (input) => {
        const url = new URL(input instanceof Request ? input.url : input);
        const n = Number(url.pathname.slice(1) || "0");
        return Promise.resolve(
          new Response(null, { status: 302, headers: { ...good, location: `/${String(n + 1)}` } }),
        );
      },
    });
    expect(result.skipped.find((s) => s.id === "redirect")?.reason).toMatch(/more than 5/);
  });

  it("reports a burst that fails part-way as skipped, not as passing", async () => {
    let calls = 0;
    const result = await runLiveChecks("http://localhost:3000/", {
      burst: true,
      fetch: (input) => {
        const url = input instanceof Request ? input.url : input.toString();
        if (url === "http://localhost:3000/") calls++;
        if (calls > 3) return Promise.reject(new TypeError("socket hang up"));
        return Promise.resolve(new Response("ok", { headers: good }));
      },
    });
    expect(ids(result)).not.toContain("no-rate-limit");
    expect(result.skipped.find((s) => s.id === "rate-limit")?.reason).toMatch(/socket hang up/);
  });
});
