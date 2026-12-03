import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { captureLogger, expressVersions, testEnv } from "./helpers";

describe.each(expressVersions)(
  "websec.protect and the default instance (%s)",
  (_name, createApp) => {
    it("mounts websec, the routes, then 404 and error handlers", async () => {
      const { websec } = await import("../src/index");
      const app = createApp();
      websec.protect(
        app,
        (a) => {
          a.get("/ok", (_req, res) => res.json({ ok: true }));
          a.get("/boom", () => {
            throw new Error("internal");
          });
        },
        { logging: { logger: captureLogger().logger } },
        { env: testEnv, warn: () => undefined },
      );
      expect((await request(app).get("/ok")).status).toBe(200);
      const missing = await request(app).get("/missing");
      expect((missing.body as { error: { code: string } }).error.code).toBe("NOT_FOUND");
      expect((await request(app).get("/boom")).status).toBe(500);
      // The static helpers now use this instance.
      expect(typeof websec.authLimiter()).toBe("function");
    });
  },
);

describe("static helpers before websec() is called", () => {
  it("throw a clear error", async () => {
    vi.resetModules();
    const fresh = await import("../src/index");
    expect(() => fresh.websec.authLimiter()).toThrow(/Call websec\(\) first/);
  });
});
