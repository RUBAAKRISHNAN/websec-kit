import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp } from "./helpers";

/*
 * Responses that must never be stored by a browser or shared cache:
 * - error responses (404, 4xx blocks, 500): they carry a request id and
 *   describe one request; a cached 404 or 403 would also outlive a fix;
 * - responses that set a cookie through secureCookie(): a shared cache that
 *   stored one would replay the Set-Cookie (someone's session) to others.
 * Found by the ZAP baseline scan (rule 10049, "Storable and Cacheable
 * Content") on the protected demo app.
 */
describe.each(expressVersions)("Cache-Control (%s)", (_name, createApp) => {
  const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a, sec) => {
    a.get("/plain", (_req, res) => res.json({ ok: true }));
    a.get("/login-like", (_req, res) => {
      sec.secureCookie(res, "sid", "abc");
      res.json({ ok: true });
    });
    a.get("/own-policy", (_req, res) => {
      sec.secureCookie(res, "sid", "abc");
      // The app can still choose its own policy after setting the cookie.
      res.set("Cache-Control", "private, max-age=60");
      res.json({ ok: true });
    });
    a.post("/echo", (req, res) => res.json(req.body as object));
    a.get("/boom", () => {
      throw new Error("boom");
    });
  });

  it.each([
    ["a 404", () => request(app).get("/missing"), 404],
    ["a 500", () => request(app).get("/boom"), 500],
    [
      "a blocked request (400)",
      () =>
        request(app)
          .post("/echo")
          .send({ password: { $ne: null } }),
      400,
    ],
  ])("error responses are not stored: %s", async (_label, send, status) => {
    const res = await send();
    expect(res.status).toBe(status);
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("a response that sets a cookie with secureCookie() is not stored", async () => {
    const res = await request(app).get("/login-like");
    expect(res.headers["set-cookie"]).toBeDefined();
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("the app can still set its own policy after secureCookie()", async () => {
    const res = await request(app).get("/own-policy");
    expect(res.headers["cache-control"]).toBe("private, max-age=60");
  });

  it("leaves ordinary responses alone (caching is the app's choice)", async () => {
    const res = await request(app).get("/plain");
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBeUndefined();
  });
});
