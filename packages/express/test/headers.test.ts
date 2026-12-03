import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp } from "./helpers";

describe.each(expressVersions)("security headers (%s)", (_name, createApp) => {
  const { app } = makeApp(createApp, {}, (a) => {
    a.get("/ok", (_req, res) => res.json({ ok: true }));
    a.get("/boom", () => {
      throw new Error("boom");
    });
  });

  it.each([
    ["a normal response", "/ok", 200],
    ["a 404", "/missing", 404],
    ["an error response", "/boom", 500],
  ])("are present on %s", async (_label, path, status) => {
    const res = await request(app).get(path);
    expect(res.status).toBe(status);
    const csp = res.headers["content-security-policy"] as string;
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("script-src-attr 'none'");
    expect(csp).not.toContain("unsafe-inline");
    expect(res.headers["strict-transport-security"]).toBe("max-age=31536000; includeSubDomains");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["x-frame-options"]).toBe("DENY");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["cross-origin-opener-policy"]).toBe("same-origin");
    expect(res.headers["cross-origin-resource-policy"]).toBe("same-origin");
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-request-id"]).toMatch(/^[0-9a-f-]{36}$/);
  });
});
