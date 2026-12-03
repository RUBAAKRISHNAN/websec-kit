import request from "supertest";
import { describe, expect, it } from "vitest";
import { blocked, expressVersions, makeApp } from "./helpers";

describe.each(expressVersions)("rate limiting (%s)", (_name, createApp) => {
  it("blocks the 101st request with the default global limit", async () => {
    const { app, entries } = makeApp(createApp, {}, (a) => {
      a.get("/ping", (_req, res) => res.send("pong"));
    });
    for (let i = 0; i < 100; i++) {
      const res = await request(app).get("/ping");
      expect(res.status).toBe(200);
    }
    const res = await request(app).get("/ping?token=secret-value");
    expect(res.status).toBe(429);
    expect((res.body as { error: { code: string } }).error.code).toBe("RATE_LIMITED");
    const logs = blocked(entries);
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({ reason: "RATE_LIMITED", method: "GET", path: "/ping" });
    expect(JSON.stringify(logs[0])).not.toContain("secret-value");
  });

  it("shows the remaining count in standard headers", async () => {
    const { app } = makeApp(createApp, { rateLimit: { global: { limit: 5 } } }, (a) => {
      a.get("/ping", (_req, res) => res.send("pong"));
    });
    const res = await request(app).get("/ping");
    expect(res.headers["ratelimit"]).toMatch(/r=4/);
    expect(res.headers["ratelimit-policy"]).toMatch(/q=5/);
    expect(res.headers["x-ratelimit-limit"]).toBeUndefined();
  });

  it("blocks the 6th login attempt with authLimiter", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a, sec) => {
      a.post("/login", sec.authLimiter(), (_req, res) => res.status(401).json({ ok: false }));
    });
    for (let i = 0; i < 5; i++) {
      expect((await request(app).post("/login")).status).toBe(401);
    }
    expect((await request(app).post("/login")).status).toBe(429);
  });

  it("cannot be evaded with a spoofed X-Forwarded-For when trustProxy is false", async () => {
    const { app } = makeApp(createApp, { rateLimit: { global: { limit: 2 } } }, (a) => {
      a.get("/ping", (_req, res) => res.send("pong"));
    });
    const statuses: number[] = [];
    for (let i = 0; i < 4; i++) {
      const res = await request(app)
        .get("/ping")
        .set("X-Forwarded-For", `203.0.113.${String(i)}`);
      statuses.push(res.status);
    }
    expect(statuses).toEqual([200, 200, 429, 429]);
  });

  it("uses the forwarded client IP when trustProxy is set", async () => {
    const { app } = makeApp(
      createApp,
      { trustProxy: 1, rateLimit: { global: { limit: 1 } } },
      (a) => {
        a.get("/ip", (req, res) => res.send(req.ip));
      },
    );
    const a = await request(app).get("/ip").set("X-Forwarded-For", "203.0.113.1");
    const b = await request(app).get("/ip").set("X-Forwarded-For", "203.0.113.2");
    expect(a.text).toBe("203.0.113.1");
    expect(b.status).toBe(200);
  });
});
