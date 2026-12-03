import { describe, expect, it } from "vitest";
import { resolveConfig } from "../src/index";
import { catchConfigError, collectWarnings, STRONG } from "./helpers";

/*
 * Decision (Phase 2 start): fail closed. Only NODE_ENV "development" or
 * "test" relax the rules; anything else, including unset, is strict.
 */

const secrets = { SESSION_SECRET: STRONG, CSRF_SECRET: STRONG, JWT_SECRET: STRONG };

describe("NODE_ENV: strict unless development or test", () => {
  it.each([
    ["unset", undefined],
    ["empty", ""],
    ["Production", "Production"],
    ["production", "production"],
    ["staging", "staging"],
    ["dev", "dev"],
  ])("%s is strict", (_label, value) => {
    const { warn } = collectWarnings();
    const env = value === undefined ? { ...secrets } : { ...secrets, NODE_ENV: value };
    const config = resolveConfig({}, { env, warn });
    expect(config.strict).toBe(true);
    expect(config.cookies.secure).toBe(true);
  });

  it.each(["development", "test", " Development ", "TEST"])("%s relaxes", (value) => {
    const { warn } = collectWarnings();
    const config = resolveConfig({}, { env: { NODE_ENV: value }, warn });
    expect(config.strict).toBe(false);
    expect(config.cookies.secure).toBe(false);
  });

  it("explains an unset NODE_ENV first in the startup error", () => {
    const error = catchConfigError(() => resolveConfig({}, { env: {}, warn: () => undefined }));
    expect(error.issues[0]).toEqual({
      path: "NODE_ENV",
      message:
        "NODE_ENV is not set, so websec-kit is using production rules. For local work run with " +
        "NODE_ENV=development. For deployment set NODE_ENV=production and the required secrets.",
    });
    expect(error.issues.map((i) => i.path).slice(1)).toEqual([
      "env.SESSION_SECRET",
      "env.CSRF_SECRET",
      "env.JWT_SECRET",
    ]);
  });

  it("names an unknown NODE_ENV value in the error", () => {
    const error = catchConfigError(() =>
      resolveConfig({}, { env: { NODE_ENV: "staging" }, warn: () => undefined }),
    );
    expect(error.issues[0]?.message).toContain('NODE_ENV is "staging"');
  });

  it("explains the mode when the schema also fails", () => {
    const error = catchConfigError(() =>
      resolveConfig({ logging: { level: "loud" } } as never, { env: {}, warn: () => undefined }),
    );
    expect(error.issues[0]?.path).toBe("NODE_ENV");
  });

  it("does not add the explanation when NODE_ENV=production is set explicitly", () => {
    const error = catchConfigError(() =>
      resolveConfig({}, { env: { NODE_ENV: "production" }, warn: () => undefined }),
    );
    expect(error.issues.map((i) => i.path)).not.toContain("NODE_ENV");
  });

  it("warns (without failing) when NODE_ENV is unset but secrets are fine", () => {
    const { warn, messages } = collectWarnings();
    resolveConfig(
      {
        rateLimit: { store: () => ({ increment: () => 1, decrement: () => 0, resetKey: () => 0 }) },
      },
      { env: secrets, warn },
    );
    expect(messages).toEqual([expect.stringContaining("NODE_ENV is not set")]);
  });
});
