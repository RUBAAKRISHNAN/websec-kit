import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { deepMerge, resolveConfig, type ResolveOptions, type WebsecUserConfig } from "../src/index";
import { catchConfigError, collectWarnings, devEnv, prodEnv } from "./helpers";

/*
 * Tests added after the independent review of Phase 1. Each block names the
 * finding it covers.
 */

const quiet = { env: devEnv, warn: () => undefined };

function issuesFor(
  config: unknown,
  options: ResolveOptions = quiet,
): { path: string; message: string }[] {
  return catchConfigError(() => resolveConfig(config as WebsecUserConfig, options)).issues.slice();
}

describe("review #1: no wildcard hosts in origins", () => {
  it.each(["https://*.example.com", "https://*", "*.example.com"])("rejects %s", (origin) => {
    const issues = issuesFor({ cors: { origins: [origin] } });
    expect(issues[0]?.path).toBe("cors.origins[0]");
    expect(issues[0]?.message).toMatch(/wildcard/);
  });

  it("rejects a wildcard host with credentials in production", () => {
    const issues = issuesFor(
      { cors: { origins: ["https://*.example.com"], credentials: true } },
      { env: prodEnv, warn: () => undefined },
    );
    expect(issues.map((i) => i.path)).toContain("cors.origins[0]");
  });

  it('rejects "*" mixed with exact origins', () => {
    const issues = issuesFor({ cors: { origins: ["*", "https://a.example"] } });
    expect(issues[0]?.message).toMatch(/cannot be mixed/);
  });

  it("accepts IPv6 and IDN origins in their canonical form", () => {
    const config = resolveConfig(
      { cors: { origins: ["https://[2001:db8::1]:8443", "https://xn--bcher-kva.example"] } },
      quiet,
    );
    expect(config.cors.origins).toHaveLength(2);
  });

  it("suggests the canonical form for a default port and a trailing slash", () => {
    const issues = issuesFor({
      cors: { origins: ["https://a.example:443", "https://B.example/"] },
    });
    expect(issues[0]?.message).toContain('Use "https://a.example"');
    expect(issues[1]?.message).toContain('Use "https://b.example"');
  });
});

describe("review #2: NODE_ENV handling", () => {
  it("treats Production in any case, with spaces, as production", () => {
    const issues = issuesFor({}, { env: { NODE_ENV: " Production " }, warn: () => undefined });
    expect(issues.map((i) => i.path)).toContain("env.SESSION_SECRET");
  });

  it("warns loudly when NODE_ENV is not set", () => {
    const { warn, messages } = collectWarnings();
    resolveConfig({ env: { enabled: false } }, { env: {}, warn });
    expect(messages[0]).toMatch(/NODE_ENV is not set/);
  });
});

describe("review #3: schema and environment problems in one run", () => {
  it("reports both kinds together", () => {
    const issues = issuesFor(
      { cors: { origins: ["http://evil.example"] }, rateLimit: { global: { limit: -1 } } },
      { env: { NODE_ENV: "production" }, warn: () => undefined },
    );
    expect(issues.map((i) => i.path)).toEqual([
      "rateLimit.global.limit",
      "cors.origins[0]",
      "env.SESSION_SECRET",
      "env.CSRF_SECRET",
      "env.JWT_SECRET",
    ]);
  });

  it("includes cookie problems found while the schema also fails", () => {
    const issues = issuesFor(
      { cookies: { secure: false }, logging: { level: "loud" } },
      { env: prodEnv, warn: () => undefined },
    );
    expect(issues.map((i) => i.path)).toEqual(["logging.level", "cookies.secure"]);
  });
});

describe("review #4: cookie attribute injection", () => {
  it("rejects ; in cookie path and odd domains", () => {
    const issues = issuesFor({
      cookies: { path: "/;Domain=evil.example", domain: "a.example;SameSite=None" },
    });
    expect(issues.map((i) => i.path).sort()).toEqual(["cookies.domain", "cookies.path"]);
  });

  it("accepts a normal domain and path", () => {
    const config = resolveConfig({ cookies: { domain: ".example.com", path: "/app" } }, quiet);
    expect(config.cookies.domain).toBe(".example.com");
  });
});

describe("review #5: default redaction covers nested credentials", () => {
  it("lists body, csrf and api-key paths", async () => {
    const { defaults } = await import("../src/index");
    expect(defaults.logging.redact).toEqual(
      expect.arrayContaining([
        "req.body.password",
        "req.body.token",
        'req.headers["x-csrf-token"]',
        'req.headers["x-api-key"]',
        "*.secret",
      ]),
    );
  });
});

describe("review #6: CSP values helmet would reject", () => {
  it("rejects unquoted keywords, nonces and hashes", () => {
    const issues = issuesFor({
      headers: {
        contentSecurityPolicy: {
          directives: { scriptSrc: ["self", "unsafe-inline", "nonce-abc", "sha256-xyz"] },
        },
      },
    });
    expect(issues).toHaveLength(4);
    expect(issues[0]?.message).toContain(`"'self'"`);
  });

  it("rejects removing defaultSrc and unknown directive names", () => {
    const issues = issuesFor({
      headers: {
        contentSecurityPolicy: { directives: { defaultSrc: null, scriptsrc: ["'self'"] } },
      },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "headers.contentSecurityPolicy.directives.defaultSrc",
      "headers.contentSecurityPolicy.directives.scriptsrc",
    ]);
  });

  it("accepts quoted keywords and hosts", () => {
    const config = resolveConfig(
      {
        headers: {
          contentSecurityPolicy: {
            directives: { scriptSrc: ["'self'", "'nonce-abc'", "https://cdn.example"] },
          },
        },
      },
      quiet,
    );
    expect(config.headers.contentSecurityPolicy.directives.scriptSrc).toHaveLength(3);
  });
});

describe("review #7/#8: getters, proxies, cycles, deep input", () => {
  it("reads a getter once, so it can't swap in a payload after the check", () => {
    let reads = 0;
    const user = {
      get cors(): unknown {
        reads++;
        return reads === 1 ? {} : (JSON.parse('{"__proto__": {"admin": true}}') as unknown);
      },
    };
    deepMerge({ cors: {} }, user);
    expect(reads).toBe(1);
    expect(({} as Record<string, unknown>)["admin"]).toBeUndefined();
  });

  it("checks a Proxy's values through the same snapshot", () => {
    const proxy = new Proxy(
      {},
      {
        ownKeys: () => ["__proto__"],
        getOwnPropertyDescriptor: () => ({ enumerable: true, configurable: true, value: {} }),
        get: () => ({ admin: true }),
      },
    );
    expect(catchConfigError(() => deepMerge({}, proxy)).issues[0]?.path).toBe("__proto__");
  });

  it("rejects circular config with a clear error", () => {
    const user: Record<string, unknown> = { cors: {} };
    (user["cors"] as Record<string, unknown>)["self"] = user;
    const error = catchConfigError(() => resolveConfig(user, quiet));
    expect(error.issues[0]?.path).toBe("cors.self");
    expect(error.issues[0]?.message).toMatch(/circular/);
  });

  it("rejects very deep input instead of crashing", () => {
    let deep: Record<string, unknown> = {};
    for (let i = 0; i < 5000; i++) deep = { a: deep };
    const error = catchConfigError(() => deepMerge({}, deep));
    expect(error.issues[0]?.message).toMatch(/nested too deeply/);
  });

  it("accepts Object.create(null) input", () => {
    const user = Object.create(null) as Record<string, unknown>;
    user["trustProxy"] = 1;
    expect(resolveConfig(user as WebsecUserConfig, quiet).trustProxy).toBe(1);
  });

  it("allows the same object to appear twice (not a cycle)", () => {
    const shared = ["https://a.example"];
    const result = deepMerge({}, { a: shared, b: shared });
    expect(result).toEqual({ a: shared, b: shared });
  });
});

describe("review #9: secret names", () => {
  it("only accepts UPPER_SNAKE_CASE names", () => {
    const issues = issuesFor({ env: { requiredSecrets: ["constructor", "toJSON", "lower_case"] } });
    expect(issues).toHaveLength(3);
  });

  it("ignores inherited values and treats blank secrets as missing", () => {
    const env = Object.create({ JWT_SECRET: "x".repeat(40) }) as Record<string, string>;
    env["NODE_ENV"] = "production";
    env["SESSION_SECRET"] = " ".repeat(40);
    env["CSRF_SECRET"] = "y".repeat(40);
    const issues = issuesFor({}, { env, warn: () => undefined });
    expect(issues.map((i) => i.path)).toEqual(["env.SESSION_SECRET", "env.JWT_SECRET"]);
  });
});

describe("review #10: messages can't be forged", () => {
  it("escapes newlines in origins and keys", () => {
    const error = catchConfigError(() =>
      resolveConfig({ cors: { origins: ["https://example.com\n  - fake: ok"] } }, quiet),
    );
    expect(error.message.split("\n")).toHaveLength(2);
    const keyError = catchConfigError(() =>
      resolveConfig(JSON.parse('{"a\\n  - fake": 1}') as WebsecUserConfig, quiet),
    );
    expect(keyError.message.split("\n")).toHaveLength(2);
    expect(keyError.issues[0]?.path).toBe('["a\\n  - fake"]');
  });

  it('does not suggest "https://null"', () => {
    const [issue] = issuesFor({ cors: { origins: ["null"] } });
    expect(issue?.message).not.toContain("https://null");
  });
});

describe("review #11: bounds and unsafe values", () => {
  it("rejects huge body limits and windows, accepts upper-case units", () => {
    const issues = issuesFor({
      bodyLimit: { json: "99999999mb" },
      rateLimit: { global: { windowMs: 1e15 } },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "bodyLimit.json",
      "rateLimit.global.windowMs",
    ]);
    expect(resolveConfig({ bodyLimit: { json: "1MB" } }, quiet).bodyLimit.json).toBe("1MB");
  });

  it("refuses to let POST or DELETE skip CSRF", () => {
    const issues = issuesFor({ csrf: { ignoredMethods: ["GET", "POST"] } });
    expect(issues[0]?.path).toBe("csrf.ignoredMethods[1]");
    expect(issues[0]?.message).toMatch(/ignorePaths/);
    expect(issues[0]?.message.match(/received/g)).toHaveLength(1);
  });
});

describe("review #12: risky production choices warn", () => {
  it("warns about trustProxy true, disabled env checks and a dropped __Host- prefix", () => {
    const { warn, messages } = collectWarnings();
    resolveConfig(
      { trustProxy: true, env: { enabled: false }, cookies: { domain: "example.com" } },
      { env: { NODE_ENV: "production" }, warn },
    );
    // trustProxy, env checks, __Host- prefix, and the per-process rate-limit note.
    expect(messages).toHaveLength(4);
  });

  it("notes once that rate limits are per-process, only in strict mode and only without a store", () => {
    const strict = collectWarnings();
    resolveConfig({}, { env: prodEnv, warn: strict.warn });
    expect(strict.messages).toEqual([
      "websec-kit: Rate limits are per-process. Set rateLimit.store if you run more than one instance.",
    ]);
    const withStore = collectWarnings();
    const store = () => ({
      increment: () => 1,
      decrement: () => undefined,
      resetKey: () => undefined,
    });
    resolveConfig({ rateLimit: { store } }, { env: prodEnv, warn: withStore.warn });
    expect(withStore.messages).toEqual([]);
    const dev = collectWarnings();
    resolveConfig({}, { env: { ...prodEnv, NODE_ENV: "development" }, warn: dev.warn });
    expect(dev.messages).toEqual([]);
  });

  it("asks for a store factory, not a store object, and checks onStoreError values", () => {
    const store = { increment: () => 1, decrement: () => undefined, resetKey: () => undefined };
    const issues = issuesFor({
      rateLimit: { store: store as never, authRoutes: { onStoreError: "ignore" as never } },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "rateLimit.authRoutes.onStoreError",
      "rateLimit.store",
    ]);
    expect(issues.find((i) => i.path === "rateLimit.store")?.message).toMatch(/factory/);
  });

  it("keeps a store factory usable after freezing", () => {
    const store = () => ({
      increment: () => 1,
      decrement: () => undefined,
      resetKey: () => undefined,
    });
    const config = resolveConfig({ rateLimit: { store } }, quiet);
    expect(config.rateLimit.store).toBe(store);
    expect(config.rateLimit.authRoutes.onStoreError).toBe("block");
    expect(config.rateLimit.global.onStoreError).toBe("allow");
  });
});

describe("review #13: secrets", () => {
  it("never puts __Host- on a non-secure cookie", () => {
    const config = resolveConfig({ cookies: { secure: false, hostPrefix: true } }, quiet);
    expect(config.cookies.prefix).toBe("");
  });

  it("stays hidden from showHidden inspect", () => {
    const config = resolveConfig({}, { env: prodEnv });
    expect(inspect(config, { showHidden: true, depth: 10 })).not.toContain(prodEnv.JWT_SECRET);
  });
});

describe("security review: csrf.ignorePaths can't cover the whole site", () => {
  it.each(["/", "/*", "//*", "/api//x"])("rejects %s", (path) => {
    const issues = issuesFor({ csrf: { ignorePaths: [path] } });
    expect(issues[0]?.path).toBe("csrf.ignorePaths[0]");
  });

  it("accepts specific routes", () => {
    const paths = ["/api/webhooks", "/api/*"];
    expect(resolveConfig({ csrf: { ignorePaths: paths } }, quiet).csrf.ignorePaths).toEqual(paths);
  });
});

describe("phase 2 config additions", () => {
  it("accepts a csrf session hook and a logger, and leaves them unfrozen", () => {
    // Like a real pino logger: a class instance, not a plain object.
    class FakeLogger {
      info(): void {}
      warn(): void {}
      error(): void {}
      child(): this {
        return this;
      }
    }
    const logger = new FakeLogger();
    const getSessionIdentifier = () => "session-1";
    const config = resolveConfig({ csrf: { getSessionIdentifier }, logging: { logger } }, quiet);
    expect(config.csrf.getSessionIdentifier).toBe(getSessionIdentifier);
    expect(config.logging.logger).toBe(logger);
    expect(Object.isFrozen(logger)).toBe(false);
  });

  it("rejects a non-function hook and a non-logger", () => {
    const issues = issuesFor({ csrf: { getSessionIdentifier: "x" }, logging: { logger: {} } });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "csrf.getSessionIdentifier",
      "logging.logger",
    ]);
  });

  it("enforces the OWASP argon2id minimums and JWT settings", () => {
    const issues = issuesFor({
      passwords: { memoryCost: 1024, timeCost: 1 },
      jwt: { algorithm: "none", expiresIn: "forever" },
      access: { missingResourceStatus: 500 },
    });
    expect(issues.map((i) => i.path).sort()).toEqual([
      "access.missingResourceStatus",
      "jwt.algorithm",
      "jwt.expiresIn",
      "passwords.memoryCost",
      "passwords.timeCost",
    ]);
  });
});
