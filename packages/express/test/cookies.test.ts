import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp, strictEnv } from "./helpers";

describe.each(expressVersions)("secureCookie and cspNonce (%s)", (_name, createApp) => {
  const routes = (a: import("express").Express, sec: import("../src/index").WebsecStack) => {
    a.get("/cookie", (_req, res) => {
      const name = sec.secureCookie(res, "session", "abc");
      res.json({ name });
    });
    a.get("/strict-cookie", (_req, res) => {
      sec.secureCookie(res, "pref", "dark", {
        sameSite: "strict",
        httpOnly: false,
        maxAge: 60_000,
      });
      res.end();
    });
    a.get("/page", sec.cspNonce(), (_req, res) =>
      res.json({ nonce: res.locals["nonce"] as string }),
    );
    a.get("/plain", (_req, res) => res.end());
  };

  it("uses Secure and the __Host- prefix in strict mode", async () => {
    const { app } = makeApp(createApp, {}, routes, strictEnv);
    const res = await request(app).get("/cookie");
    expect((res.body as { name: string }).name).toBe("__Host-session");
    const cookie = (res.headers["set-cookie"] as unknown as string[]).join(";");
    expect(cookie).toMatch(/__Host-session=abc/);
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/Secure/);
    expect(cookie).toMatch(/SameSite=Lax/);
    expect(cookie).toMatch(/Path=\//);
    expect(cookie).toMatch(/Max-Age=7200/);
  });

  it("drops Secure and the prefix in development", async () => {
    const { app } = makeApp(createApp, {}, routes);
    const res = await request(app).get("/cookie");
    expect((res.body as { name: string }).name).toBe("session");
    expect((res.headers["set-cookie"] as unknown as string[]).join(";")).not.toMatch(/Secure/);
  });

  it("lets a route override options", async () => {
    const { app } = makeApp(createApp, {}, routes, strictEnv);
    const cookie = (
      (await request(app).get("/strict-cookie")).headers["set-cookie"] as unknown as string[]
    ).join(";");
    expect(cookie).toMatch(/SameSite=Strict/);
    expect(cookie).not.toMatch(/HttpOnly/);
    expect(cookie).toMatch(/Max-Age=60/);
  });

  it("adds a fresh nonce to the CSP header for that response only", async () => {
    const { app } = makeApp(createApp, {}, routes);
    const a = await request(app).get("/page");
    const b = await request(app).get("/page");
    const nonceA = (a.body as { nonce: string }).nonce;
    expect(nonceA).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(nonceA).not.toBe((b.body as { nonce: string }).nonce);
    expect(a.headers["content-security-policy"]).toContain(`script-src 'self' 'nonce-${nonceA}'`);
    expect(a.headers["content-security-policy"]).toContain(`style-src 'self' 'nonce-${nonceA}'`);
    const plain = await request(app).get("/plain");
    expect(plain.headers["content-security-policy"]).not.toContain("nonce-");
  });
});
