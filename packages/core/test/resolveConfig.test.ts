import { inspect } from "node:util";
import { describe, expect, it, vi } from "vitest";
import { defaults, resolveConfig } from "../src/index";
import { catchConfigError, collectWarnings, devEnv, prodEnv, STRONG } from "./helpers";

describe("resolveConfig: basics", () => {
  it("works with no config at all", () => {
    const { warn } = collectWarnings();
    const config = resolveConfig(undefined, { env: devEnv, warn });
    expect(config.headers.enabled).toBe(true);
    expect(config.isProduction).toBe(false);
  });

  it("applies a nested override and keeps other defaults", () => {
    const config = resolveConfig({ rateLimit: { global: { limit: 50 } } }, { env: prodEnv });
    expect(config.rateLimit.global.limit).toBe(50);
    expect(config.rateLimit.global.windowMs).toBe(defaults.rateLimit.global.windowMs);
    expect(config.rateLimit.authRoutes.limit).toBe(5);
  });

  it("lets a CSP directive be removed with null", () => {
    const config = resolveConfig(
      { headers: { contentSecurityPolicy: { directives: { upgradeInsecureRequests: null } } } },
      { env: prodEnv },
    );
    expect(config.headers.contentSecurityPolicy.directives["upgradeInsecureRequests"]).toBeNull();
    expect(config.headers.contentSecurityPolicy.directives["defaultSrc"]).toEqual(["'self'"]);
  });

  it("returns a deeply frozen config", () => {
    const config = resolveConfig({ cors: { origins: ["https://app.example"] } }, { env: prodEnv });
    expect(Object.isFrozen(config)).toBe(true);
    expect(Object.isFrozen(config.cors)).toBe(true);
    expect(Object.isFrozen(config.cors.origins)).toBe(true);
    expect(() => {
      (config.cors.origins as string[]).push("https://evil.example");
    }).toThrow(TypeError);
  });

  it("never changes the defaults object, even after many resolves", () => {
    const before = JSON.stringify(defaults);
    for (let i = 0; i < 5; i++) {
      resolveConfig(
        { cors: { origins: ["https://a.example"] }, csrf: { ignorePaths: ["/api/*"] } },
        { env: prodEnv },
      );
    }
    expect(JSON.stringify(defaults)).toBe(before);
  });

  it("does not mutate the user's config", () => {
    const user = { cors: { origins: ["https://a.example"] } };
    const copy = structuredClone(user);
    resolveConfig(user, { env: prodEnv });
    expect(user).toEqual(copy);
  });

  it("rejects prototype pollution payloads", () => {
    const payload: unknown = JSON.parse('{"__proto__": {"admin": true}}');
    const error = catchConfigError(() => resolveConfig(payload as object, { env: prodEnv }));
    expect(error.issues[0]?.path).toBe("__proto__");
    expect(({} as Record<string, unknown>)["admin"]).toBeUndefined();
  });

  it("reads process.env and console.warn when no options are given", () => {
    const original = process.env["NODE_ENV"];
    process.env["NODE_ENV"] = "test";
    try {
      const config = resolveConfig({ env: { enabled: false } });
      expect(config.isProduction).toBe(false);
    } finally {
      process.env["NODE_ENV"] = original;
    }
  });
});

describe("resolveConfig: production", () => {
  it("resolves secure cookies and the __Host- prefix", () => {
    const config = resolveConfig({}, { env: prodEnv });
    expect(config.isProduction).toBe(true);
    expect(config.cookies.secure).toBe(true);
    expect(config.cookies.prefix).toBe("__Host-");
  });

  it("does not use the __Host- prefix when a domain or a non-root path is set", () => {
    expect(
      resolveConfig({ cookies: { domain: "example.com" } }, { env: prodEnv }).cookies.prefix,
    ).toBe("");
    expect(resolveConfig({ cookies: { path: "/app" } }, { env: prodEnv }).cookies.prefix).toBe("");
    expect(resolveConfig({ cookies: { hostPrefix: false } }, { env: prodEnv }).cookies.prefix).toBe(
      "",
    );
  });

  it("refuses insecure cookies", () => {
    const error = catchConfigError(() =>
      resolveConfig({ cookies: { secure: false } }, { env: prodEnv }),
    );
    expect(error.issues[0]?.path).toBe("cookies.secure");
  });

  it("refuses http:// origins except localhost", () => {
    const error = catchConfigError(() =>
      resolveConfig(
        {
          cors: {
            origins: [
              "http://app.example",
              "http://localhost:3000",
              "http://127.0.0.1:8080",
              "http://[::1]:5173",
              "https://app.example",
            ],
          },
        },
        { env: prodEnv },
      ),
    );
    expect(error.issues.map((i) => i.path)).toEqual(["cors.origins[0]"]);
  });

  it("fails when a required secret is missing", () => {
    const env = { ...prodEnv, JWT_SECRET: undefined };
    const error = catchConfigError(() => resolveConfig({}, { env }));
    expect(error.issues).toHaveLength(1);
    expect(error.issues[0]?.path).toBe("env.JWT_SECRET");
    expect(error.issues[0]?.message).toMatch(/is not set/);
  });

  it("fails when a secret is too short and never prints its value", () => {
    const shortSecret = "hunter2-short-value";
    const error = catchConfigError(() =>
      resolveConfig({}, { env: { ...prodEnv, CSRF_SECRET: shortSecret } }),
    );
    expect(error.message).toContain("CSRF_SECRET");
    expect(error.message).toContain(String(shortSecret.length));
    expect(error.message).not.toContain(shortSecret);
  });

  it("checks custom secret names and lengths", () => {
    const config = resolveConfig(
      { env: { requiredSecrets: ["API_KEY"], minSecretLength: 8 } },
      { env: { NODE_ENV: "production", API_KEY: "12345678" } },
    );
    expect(config.secrets["API_KEY"]).toBe("12345678");
  });

  it("lists every environment problem at once", () => {
    const error = catchConfigError(() =>
      resolveConfig(
        { cookies: { secure: false }, cors: { origins: ["http://app.example"] } },
        { env: { NODE_ENV: "production" } },
      ),
    );
    expect(error.issues.map((i) => i.path)).toEqual([
      "cookies.secure",
      "cors.origins[0]",
      "env.SESSION_SECRET",
      "env.CSRF_SECRET",
      "env.JWT_SECRET",
    ]);
  });

  it("skips the secret check when env is disabled", () => {
    const config = resolveConfig({ env: { enabled: false } }, { env: { NODE_ENV: "production" } });
    expect(Object.keys(config.secrets)).toEqual([]);
  });
});

describe("resolveConfig: development", () => {
  it("relaxes secure cookies and drops the __Host- prefix", () => {
    const { warn } = collectWarnings();
    const config = resolveConfig({}, { env: devEnv, warn });
    expect(config.cookies.secure).toBe(false);
    expect(config.cookies.prefix).toBe("");
  });

  it("keeps secure cookies when the user asks for them", () => {
    const { warn } = collectWarnings();
    const config = resolveConfig({ cookies: { secure: true } }, { env: devEnv, warn });
    expect(config.cookies.secure).toBe(true);
    expect(config.cookies.prefix).toBe("__Host-");
  });

  it("warns about missing secrets and generates temporary ones", () => {
    const { warn, messages } = collectWarnings();
    const config = resolveConfig(
      {},
      { env: { NODE_ENV: "development", CSRF_SECRET: "short" }, warn },
    );
    expect(messages).toHaveLength(3);
    expect(messages.join("\n")).toContain("SESSION_SECRET");
    expect(messages.join("\n")).not.toContain('short"');
    for (const name of ["SESSION_SECRET", "CSRF_SECRET", "JWT_SECRET"]) {
      expect(config.secrets[name]?.length).toBeGreaterThanOrEqual(32);
    }
    expect(config.secrets["CSRF_SECRET"]).not.toBe("short");
  });

  it("uses real secrets when they are long enough", () => {
    const { warn, messages } = collectWarnings();
    const config = resolveConfig({}, { env: { ...prodEnv, NODE_ENV: "development" }, warn });
    expect(messages).toEqual([]);
    expect(config.secrets["JWT_SECRET"]).toBe(STRONG);
  });

  it("still rejects sameSite none without secure after resolving", () => {
    const { warn } = collectWarnings();
    const error = catchConfigError(() =>
      resolveConfig({ cookies: { sameSite: "none" } }, { env: devEnv, warn }),
    );
    expect(error.issues[0]?.path).toBe("cookies.sameSite");
  });
});

describe("resolveConfig: secrets never leak", () => {
  it("hides secrets from JSON, inspect, spread and Object.keys", () => {
    const config = resolveConfig({}, { env: prodEnv });
    expect(JSON.stringify(config)).not.toContain(STRONG);
    expect(inspect(config, { depth: 10 })).not.toContain(STRONG);
    expect(JSON.stringify({ ...config })).not.toContain(STRONG);
    expect(Object.keys(config)).not.toContain("secrets");
    expect(JSON.stringify(config.secrets)).toBe('"[REDACTED]"');
    expect(inspect(config.secrets)).toContain("REDACTED");
    expect(config.secrets["SESSION_SECRET"]).toBe(STRONG);
    expect(Object.isFrozen(config.secrets)).toBe(true);
  });
});

describe("resolveConfig: default warn", () => {
  it("prints development warnings with console.warn when no warn option is given", () => {
    const spy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      resolveConfig({}, { env: devEnv });
      expect(spy).toHaveBeenCalledTimes(3);
    } finally {
      spy.mockRestore();
    }
  });
});
