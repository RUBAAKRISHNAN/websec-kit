import { describe, expect, it } from "vitest";
import { defaults, websecConfigSchema } from "../src/index";

describe("defaults", () => {
  it("pass their own schema", () => {
    expect(websecConfigSchema.safeParse(defaults).success).toBe(true);
  });

  it("are deeply frozen so no caller can change them", () => {
    expect(Object.isFrozen(defaults)).toBe(true);
    expect(Object.isFrozen(defaults.cors.origins)).toBe(true);
    expect(Object.isFrozen(defaults.headers.contentSecurityPolicy.directives)).toBe(true);
  });

  // (cookies, validation and access have no switch: they always apply.)
  it("turn every section with a switch on", () => {
    const sections = [
      defaults.headers,
      defaults.cors,
      defaults.rateLimit,
      defaults.bodyLimit,
      defaults.csrf,
      defaults.sanitize,
      defaults.logging,
      defaults.env,
    ];
    for (const section of sections) expect(section.enabled).toBe(true);
    expect(defaults.trustProxy).toBe(false);
  });

  it("use the strict values the spec asks for", () => {
    const csp = defaults.headers.contentSecurityPolicy.directives;
    expect(csp["defaultSrc"]).toEqual(["'self'"]);
    expect(csp["objectSrc"]).toEqual(["'none'"]);
    expect(csp["baseUri"]).toEqual(["'self'"]);
    expect(csp["frameAncestors"]).toEqual(["'none'"]);
    expect(csp["formAction"]).toEqual(["'self'"]);
    expect(defaults.headers.strictTransportSecurity).toMatchObject({
      maxAge: 31_536_000,
      includeSubDomains: true,
    });
    expect(defaults.headers.xFrameOptions.action).toBe("deny");
    expect(defaults.headers.referrerPolicy.policy).toBe("no-referrer");
    expect(defaults.headers.xPoweredBy).toBe(false);
    expect(defaults.cors.origins).toEqual([]);
    expect(defaults.cors.credentials).toBe(false);
    expect(defaults.rateLimit.global).toMatchObject({ windowMs: 900_000, limit: 100 });
    expect(defaults.rateLimit.authRoutes).toMatchObject({
      windowMs: 900_000,
      limit: 5,
      skipSuccessfulRequests: false,
    });
    expect(defaults.rateLimit.legacyHeaders).toBe(false);
    expect(defaults.bodyLimit).toMatchObject({ json: "100kb", urlencoded: "100kb" });
    expect(defaults.cookies).toMatchObject({ httpOnly: true, secure: "auto", sameSite: "lax" });
    expect(defaults.validation.stripUnknown).toBe(true);
    expect(defaults.env.requiredSecrets).toEqual(["SESSION_SECRET", "CSRF_SECRET", "JWT_SECRET"]);
    expect(defaults.env.minSecretLength).toBe(32);
  });

  it("redact credentials in logs", () => {
    const redact = defaults.logging.redact.join(" ");
    for (const word of ["authorization", "cookie", "set-cookie", "password", "token"]) {
      expect(redact).toContain(word);
    }
  });
});
