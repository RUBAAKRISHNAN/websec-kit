import { describe, expect, it } from "vitest";
import { resolveConfig, type WebsecUserConfig } from "../src/index";
import { catchConfigError, devEnv } from "./helpers";

/** Resolves an intentionally invalid config and returns the issues. */
function issuesFor(config: unknown): { path: string; message: string }[] {
  return catchConfigError(() =>
    resolveConfig(config as WebsecUserConfig, { env: devEnv, warn: () => undefined }),
  ).issues.slice();
}

function messageAt(config: unknown, path: string): string {
  const issue = issuesFor(config).find((i) => i.path === path);
  if (!issue) throw new Error(`No issue at ${path}`);
  return issue.message;
}

describe("schema validation", () => {
  it("rejects a non-object config", () => {
    expect(issuesFor("strict")[0]?.path).toBe("");
  });

  it("rejects wrong types with received and expected", () => {
    const message = messageAt({ cors: { credentials: "yes" } }, "cors.credentials");
    expect(message).toMatch(/expected boolean/i);
    expect(message).toMatch(/received string/i);
  });

  it("rejects unknown keys and lists the valid ones", () => {
    const issues = issuesFor({ headers: { helmt: {} }, corz: {} });
    const headers = issues.find((i) => i.path === "headers.helmt");
    const root = issues.find((i) => i.path === "corz");
    expect(headers?.message).toMatch(/unknown option/i);
    expect(headers?.message).toContain("contentSecurityPolicy");
    expect(root?.message).toContain("cors");
  });

  it("rejects an origin that is not a full origin and suggests a fix", () => {
    const message = messageAt(
      { cors: { origins: ["https://ok.example", "example.com"] } },
      "cors.origins[1]",
    );
    expect(message).toBe('"example.com" is not a full origin. Use "https://example.com".');
  });

  it("rejects origins with a path, a trailing slash or credentials", () => {
    const issues = issuesFor({
      cors: {
        origins: ["https://a.example/path", "https://b.example/", "https://user:pw@c.example"],
      },
    });
    expect(issues.map((i) => i.path)).toEqual([
      "cors.origins[0]",
      "cors.origins[1]",
      "cors.origins[2]",
    ]);
    expect(issues[0]?.message).toContain('Use "https://a.example"');
  });

  it("rejects the wildcard origin together with credentials", () => {
    const message = messageAt({ cors: { origins: ["*"], credentials: true } }, "cors.origins");
    expect(message).toMatch(/"\*" cannot be used with credentials/);
  });

  it("allows the wildcard origin without credentials", () => {
    const config = resolveConfig(
      { cors: { origins: ["*"] } },
      { env: devEnv, warn: () => undefined },
    );
    expect(config.cors.origins).toEqual(["*"]);
  });

  it('rejects sameSite "none" without secure', () => {
    const message = messageAt({ cookies: { sameSite: "none", secure: false } }, "cookies.sameSite");
    expect(message).toMatch(/requires secure/i);
  });

  it("rejects negative and non-integer numbers", () => {
    const issues = issuesFor({
      rateLimit: { global: { limit: -1 }, authRoutes: { windowMs: 1.5 } },
      headers: { strictTransportSecurity: { maxAge: -5 } },
      env: { minSecretLength: 0 },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "env.minSecretLength",
      "headers.strictTransportSecurity.maxAge",
      "rateLimit.authRoutes.windowMs",
      "rateLimit.global.limit",
    ]);
  });

  it("rejects empty strings", () => {
    const issues = issuesFor({
      csrf: { cookieName: "", headerName: "" },
      env: { requiredSecrets: [""] },
      logging: { requestIdHeader: "" },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "csrf.cookieName",
      "csrf.headerName",
      "env.requiredSecrets[0]",
      "logging.requestIdHeader",
    ]);
  });

  it("rejects bad body size strings", () => {
    const message = messageAt({ bodyLimit: { json: "lots" } }, "bodyLimit.json");
    expect(message).toMatch(/size like "100kb"/);
  });

  it("rejects bad trustProxy values", () => {
    expect(issuesFor({ trustProxy: -1 })[0]?.path).toBe("trustProxy");
    expect(issuesFor({ trustProxy: ["10.0.0.0/99"] })[0]?.path).toBe("trustProxy[0]");
    expect(issuesFor({ trustProxy: ["not-an-ip"] })[0]?.path).toBe("trustProxy[0]");
  });

  it("accepts every valid trustProxy form", () => {
    const opts = { env: devEnv, warn: () => undefined };
    expect(resolveConfig({ trustProxy: true }, opts).trustProxy).toBe(true);
    expect(resolveConfig({ trustProxy: 2 }, opts).trustProxy).toBe(2);
    const list = ["loopback", "10.0.0.0/8", "203.0.113.7", "2001:db8::/32"];
    expect(resolveConfig({ trustProxy: list }, opts).trustProxy).toEqual(list);
  });

  it("rejects bad cookie names, header names and paths", () => {
    const issues = issuesFor({
      csrf: { cookieName: "bad name;", headerName: "x bad", ignorePaths: ["no-slash"] },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "csrf.cookieName",
      "csrf.headerName",
      "csrf.ignorePaths[0]",
    ]);
  });

  it("rejects a CSP directive value that would break the header", () => {
    const issues = issuesFor({
      headers: { contentSecurityPolicy: { directives: { scriptSrc: ["'self'; evil"] } } },
    });
    expect(issues[0]?.path).toBe("headers.contentSecurityPolicy.directives.scriptSrc[0]");
  });

  it("rejects an unknown logging level", () => {
    expect(issuesFor({ logging: { level: "loud" } })[0]?.path).toBe("logging.level");
  });

  it("reports every problem at once, not only the first", () => {
    const issues = issuesFor({
      cors: { origins: ["nope"], credentials: "x" },
      rateLimit: { global: { limit: 0 } },
      cookies: { sameSite: "sometimes" },
    });
    expect(issues.length).toBeGreaterThanOrEqual(4);
  });
});

describe("schema messages", () => {
  it("show what was received next to what was expected", () => {
    expect(messageAt({ rateLimit: { global: { limit: -1 } } }, "rateLimit.global.limit")).toMatch(
      /expected number to be >0 \(received -1\)/,
    );
    expect(messageAt({ cookies: { sameSite: "sometimes" } }, "cookies.sameSite")).toContain(
      '(received "sometimes")',
    );
  });

  it("shorten very long received values", () => {
    const message = messageAt({ logging: { level: "x".repeat(200) } }, "logging.level");
    expect(message).toContain("...");
    expect(message.length).toBeLessThan(200);
  });

  it("rejects origins that are not http or https", () => {
    expect(messageAt({ cors: { origins: ["ftp://files.example"] } }, "cors.origins[0]")).toMatch(
      /not a valid origin/,
    );
  });
});
