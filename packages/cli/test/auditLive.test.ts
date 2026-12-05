import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import cors from "cors";
import express, { type Express } from "express";
import { websec } from "websec-kit";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runLiveChecks } from "../src/audit/live/live";
import type { Finding } from "../src/audit/types";

/*
 * Two real servers on random local ports: one with no protection at all,
 * one using websec(). The live checks only ever send GET requests.
 */
const secrets = {
  SESSION_SECRET: "s".repeat(40),
  CSRF_SECRET: "c".repeat(40),
  JWT_SECRET: "j".repeat(40),
};

function insecureApp(): Express {
  const app = express();
  app.use(cors({ origin: true, credentials: true }));
  app.get("/", (_req, res) => {
    res.set("Server", "nginx/1.18.0");
    res.cookie("sid", "abc"); // no HttpOnly, no SameSite
    res.send("<h1>home</h1>");
  });
  // A param route: a badly encoded param makes Express throw, and its
  // default error handler prints the stack outside production.
  // (Deliberately insecure fixture for the audit to flag; never served.)
  // nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write
  app.get("/:page", (req, res) => res.send(req.params.page));
  app.set("env", "development");
  return app;
}

function protectedApp(): Express {
  const app = express();
  const security = websec(
    { logging: { enabled: false } },
    { env: { NODE_ENV: "production", ...secrets }, warn: () => undefined },
  );
  app.use(security);
  app.get("/", (_req, res) => {
    res.cookie("pref", "dark", { httpOnly: true, sameSite: "lax" });
    res.send("home");
  });
  app.use(security.notFound());
  app.use(security.errorHandler());
  return app;
}

const servers: Server[] = [];
const start = (app: Express) =>
  new Promise<string>((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${String((server.address() as AddressInfo).port)}/`);
    });
    servers.push(server);
  });
afterAll(() => {
  for (const server of servers) server.close();
});

const byId = (findings: Finding[]) => Object.fromEntries(findings.map((f) => [f.id, f.severity]));

describe("live checks", () => {
  let insecure: Awaited<ReturnType<typeof runLiveChecks>>;
  let hardened: Awaited<ReturnType<typeof runLiveChecks>>;

  beforeAll(async () => {
    insecure = await runLiveChecks(await start(insecureApp()), { fetch, burst: true });
    hardened = await runLiveChecks(await start(protectedApp()), { fetch, burst: true });
  });

  it("finds every problem on the unprotected server", () => {
    expect(byId(insecure.findings)).toEqual({
      "csp-missing": "high",
      "nosniff-missing": "medium",
      "frame-protection-missing": "medium",
      "referrer-policy-missing": "low",
      "cookie-not-httponly": "medium",
      "cookie-no-samesite": "medium",
      "cors-reflects-origin-with-credentials": "critical",
      "x-powered-by": "low",
      "server-version": "low",
      "no-rate-limit": "high",
      "stack-trace-leak": "high",
    });
    expect(insecure.findings.find((f) => f.id === "cookie-not-httponly")?.detail).toContain("sid");
  });

  it("finds nothing on the websec() server, and stops the burst at the first 429", () => {
    expect(hardened.findings).toEqual([]);
    // HSTS and the HTTPS redirect can't be checked on plain-http localhost.
    expect(hardened.skipped.map((s) => s.id).sort()).toEqual(["hsts", "https-redirect"]);
  });

  it("names the live checks that passed, and never a skipped one", () => {
    // Plain http: HSTS was not checked, so "headers" is not called passed.
    expect([...(hardened.passed ?? [])].sort()).toEqual(
      ["cookies", "cors", "error-pages", "leakage", "rate-limit"].sort(),
    );
    expect(insecure.passed ?? []).not.toContain("headers");
    expect(insecure.passed ?? []).not.toContain("rate-limit");
  });

  it("skips the burst with --no-burst", async () => {
    const result = await runLiveChecks(await start(insecureApp()), { fetch, burst: false });
    expect(result.findings.map((f) => f.id)).not.toContain("no-rate-limit");
    expect(result.skipped.map((s) => s.id)).toContain("rate-limit");
  });

  it("explains a server that can't be reached", async () => {
    await expect(runLiveChecks("http://127.0.0.1:9/", { fetch, burst: false })).rejects.toThrow(
      /Could not reach http:\/\/127\.0\.0\.1:9\//,
    );
  });
});

describe("live checks over https (simulated responses)", () => {
  /** A fake fetch answering from a table of URL -> response. */
  const fakeFetch =
    (table: Record<string, () => Response>): typeof fetch =>
    (input: string | URL | Request) => {
      const url = input instanceof Request ? input.url : String(input);
      const answer = Object.entries(table).find(([prefix]) => url.startsWith(prefix))?.[1];
      return answer === undefined
        ? Promise.reject(new TypeError("fetch failed"))
        : Promise.resolve(answer());
    };

  const strongHeaders = {
    "content-security-policy":
      "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "access-control-allow-origin": "*",
  };

  it("checks HSTS, weak CSP, Secure cookies, wildcard CORS and the http->https redirect", async () => {
    const result = await runLiveChecks("https://shop.example/", {
      burst: false,
      fetch: fakeFetch({
        "https://shop.example/": () =>
          new Response("ok", {
            headers: { ...strongHeaders, "set-cookie": "sid=1; HttpOnly; SameSite=Lax" },
          }),
        "http://shop.example/": () => new Response("plain", { status: 200 }),
      }),
    });
    expect(byId(result.findings)).toEqual({
      "hsts-missing": "high",
      "csp-weak": "medium",
      "cookie-not-secure": "high",
      "cors-wildcard": "medium",
      "no-https-redirect": "high",
    });
  });

  it("accepts a permanent redirect to https and a strong HSTS header", async () => {
    const result = await runLiveChecks("https://shop.example/", {
      burst: false,
      fetch: fakeFetch({
        "https://shop.example/": () =>
          new Response("ok", {
            headers: {
              ...strongHeaders,
              "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
              "access-control-allow-origin": "https://shop.example",
              "strict-transport-security": "max-age=31536000; includeSubDomains",
              "set-cookie": "sid=1; Secure; HttpOnly; SameSite=Strict",
            },
          }),
        "http://shop.example/": () =>
          new Response(null, { status: 301, headers: { location: "https://shop.example/" } }),
      }),
    });
    expect(result.findings).toEqual([]);
  });
});
