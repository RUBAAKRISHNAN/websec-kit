import request from "supertest";
import { describe, expect, it } from "vitest";
import type { WebsecUserConfig } from "@websec-kit/core";
import { expressVersions, makeApp } from "./helpers";

/*
 * NodeGoat trial: many server-rendered apps answer a FAILED login with 200
 * (the login page again, with an error). express-rate-limit treats every
 * status below 400 as a success, so skipSuccessfulRequests: true would
 * never count those failures. That is why the default stays false.
 */
describe.each(expressVersions)("authLimiter and successful logins (%s)", (_name, createApp) => {
  const build = (config: WebsecUserConfig = {}) =>
    makeApp(createApp, { csrf: { enabled: false }, ...config }, (a, sec) => {
      // Like NodeGoat: wrong password re-renders the page with 200.
      a.post("/login-200", sec.authLimiter(), (req, res) => {
        const ok = (req.body as { password?: string }).password === "right";
        res.status(ok ? 302 : 200).send(ok ? "" : "Invalid password");
      });
      // An API-style login: wrong password is 401.
      a.post("/login-401", sec.authLimiter(), (req, res) => {
        const ok = (req.body as { password?: string }).password === "right";
        res.status(ok ? 200 : 401).json({ ok });
      });
    });

  it("by default, an app answering failed logins with 200 is still limited", async () => {
    const { app } = build();
    const statuses = [];
    for (let i = 0; i < 6; i++) {
      statuses.push((await request(app).post("/login-200").send({ password: `guess${String(i)}` })).status);
    }
    expect(statuses).toEqual([200, 200, 200, 200, 200, 429]);
  });

  it("by default, successful logins count too", async () => {
    const { app } = build();
    for (let i = 0; i < 5; i++) await request(app).post("/login-401").send({ password: "right" });
    expect((await request(app).post("/login-401").send({ password: "right" })).status).toBe(429);
  });

  it("opt-in skipSuccessfulRequests: 2xx answers are not counted, 401s are", async () => {
    const { app } = build({ rateLimit: { authRoutes: { skipSuccessfulRequests: true } } });
    for (let i = 0; i < 10; i++) {
      expect((await request(app).post("/login-401").send({ password: "right" })).status).toBe(200);
    }
    const failures = [];
    for (let i = 0; i < 6; i++) failures.push((await request(app).post("/login-401").send({ password: "x" })).status);
    expect(failures).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it("opt-in: a spoofed X-Forwarded-For does not evade the count (trustProxy false)", async () => {
    const { app } = build({ rateLimit: { authRoutes: { skipSuccessfulRequests: true } } });
    const statuses = [];
    for (let i = 0; i < 6; i++) {
      const res = await request(app)
        .post("/login-401")
        .set("X-Forwarded-For", `203.0.113.${String(i)}`)
        .send({ password: "x" });
      statuses.push(res.status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });
});
