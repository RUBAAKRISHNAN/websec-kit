import request from "supertest";
import { describe, expect, it } from "vitest";
import { blocked, expressVersions, makeApp } from "./helpers";

const routes = (a: import("express").Express) => {
  a.get("/data", (_req, res) => res.json({ ok: true }));
};

describe.each(expressVersions)("CORS (%s)", (_name, createApp) => {
  it("allows no cross-origin requests by default and logs the attempt", async () => {
    const { app, entries } = makeApp(createApp, {}, routes);
    const res = await request(app).get("/data").set("Origin", "https://evil.example");
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    const [entry] = blocked(entries);
    expect(entry?.reason).toBe("CORS_BLOCKED");
  });

  it("does not log same-origin requests", async () => {
    const { app, entries } = makeApp(createApp, {}, routes);
    const res = await request(app)
      .get("/data")
      .set("Host", "app.example")
      .set("Origin", "http://app.example");
    expect(res.status).toBe(200);
    expect(blocked(entries)).toEqual([]);
  });

  it("allows a listed origin exactly", async () => {
    const { app } = makeApp(createApp, { cors: { origins: ["https://app.example"] } }, routes);
    const ok = await request(app).get("/data").set("Origin", "https://app.example");
    expect(ok.headers["access-control-allow-origin"]).toBe("https://app.example");
    expect(ok.headers["vary"]).toContain("Origin");
    const evil = await request(app).get("/data").set("Origin", "https://app.example.evil.example");
    expect(evil.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("answers preflight for allowed origins only", async () => {
    const { app } = makeApp(createApp, { cors: { origins: ["https://app.example"] } }, routes);
    const ok = await request(app)
      .options("/data")
      .set("Origin", "https://app.example")
      .set("Access-Control-Request-Method", "PUT")
      .set("Access-Control-Request-Headers", "content-type,x-csrf-token");
    expect(ok.status).toBe(204);
    expect(ok.headers["access-control-allow-methods"]).toContain("PUT");
    expect(ok.headers["access-control-allow-headers"]).toContain("X-CSRF-Token");
    expect(ok.headers["access-control-max-age"]).toBe("600");
    const evil = await request(app)
      .options("/data")
      .set("Origin", "https://evil.example")
      .set("Access-Control-Request-Method", "PUT");
    expect(evil.headers["access-control-allow-origin"]).toBeUndefined();
    expect(evil.headers["access-control-allow-methods"]).toBeUndefined();
  });

  it("never returns * with credentials", async () => {
    const { app } = makeApp(
      createApp,
      { cors: { origins: ["https://app.example"], credentials: true } },
      routes,
    );
    const res = await request(app).get("/data").set("Origin", "https://app.example");
    expect(res.headers["access-control-allow-origin"]).toBe("https://app.example");
    expect(res.headers["access-control-allow-credentials"]).toBe("true");
  });

  it('returns * for a public API configured with "*"', async () => {
    const { app } = makeApp(createApp, { cors: { origins: ["*"] } }, routes);
    const res = await request(app).get("/data").set("Origin", "https://anyone.example");
    expect(res.headers["access-control-allow-origin"]).toBe("*");
    expect(res.headers["access-control-allow-credentials"]).toBeUndefined();
  });
});
