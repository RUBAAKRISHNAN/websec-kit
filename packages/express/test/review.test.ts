import request from "supertest";
import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { verifyToken, TokenError, websec } from "../src/index";
import {
  blocked,
  captureLogger,
  expressVersions,
  makeApp,
  STRONG,
  strictEnv,
  testEnv,
} from "./helpers";

/*
 * Regression tests for the independent review of Phase 2. Each test is a
 * bypass or bug the reviewer reproduced; it failed before the fix.
 */

describe.each(expressVersions)("review fixes (%s)", (_name, createApp) => {
  const echo = (a: import("express").Express) => {
    a.post("/echo", (req, res) => res.json({ body: req.body as unknown }));
    a.get("/q", (req, res) => res.json({ query: req.query }));
  };

  it("keeps ordinary text that merely starts with a scheme name", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, echo);
    const res = await request(app)
      .post("/echo")
      .send({ bio: "JavaScript developer", link: "javascript:alert(1)" });
    expect(res.body).toEqual({ body: { bio: "JavaScript developer", link: "" } });
  });

  it("never changes password, secret or token fields", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, echo);
    const body = {
      password: "javascript:<b>x",
      newPassword: "a<b>c",
      apiToken: "<i>t",
      clientSecret: "<x",
    };
    const res = await request(app).post("/echo").send(body);
    expect(res.body).toEqual({ body });
  });

  it("still sanitizes ordinary fields whose names only contain those words", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, echo);
    const body = {
      bypass: "<img src=x onerror=1>",
      secretQuestion: "<script>x</script>q",
      tokenName: "<b onclick=1>t</b>",
    };
    const res = await request(app).post("/echo").send(body);
    expect(res.body).toEqual({
      body: { bypass: '<img src="x">', secretQuestion: "q", tokenName: "<b>t</b>" },
    });
  });

  it("sanitizes the query on both Express versions even with hpp off", async () => {
    const { app } = makeApp(createApp, { sanitize: { hpp: { enabled: false } } }, echo);
    const res = await request(app).get("/q").query({ x: "<img src=x onerror=alert(1)>" });
    expect(res.body).toEqual({ query: { x: '<img src="x">' } });
  });

  it("does not let object or array ids match in requireOwner", async () => {
    const { app } = makeApp(createApp, {}, (a, sec) => {
      const auth = sec.requireAuth((req) => {
        const kind = req.headers["x-kind"];
        if (kind === "object") return { id: { _id: "u1" } } as never;
        if (kind === "noid") return { name: "x" } as never;
        return { id: "7" };
      });
      a.get(
        "/obj",
        auth,
        sec.requireOwner(() => ({ _id: "u2" }) as never),
        (_req, res) => res.end(),
      );
      a.get(
        "/arr",
        auth,
        sec.requireOwner(() => ["7"] as never),
        (_req, res) => res.end(),
      );
      a.get(
        "/num",
        auth,
        sec.requireOwner(() => 7),
        (_req, res) => res.end(),
      );
    });
    expect((await request(app).get("/obj").set("x-kind", "object")).status).toBe(401);
    expect((await request(app).get("/obj").set("x-kind", "noid")).status).toBe(401);
    expect((await request(app).get("/arr")).status).toBe(403);
    // A numeric owner id still matches the same id as a string.
    expect((await request(app).get("/num")).status).toBe(200);
  });

  it("makes Express hide stack traces in strict mode even without errorHandler()", async () => {
    const sec = websec(
      { logging: { logger: captureLogger().logger } },
      { env: strictEnv, warn: () => undefined },
    );
    const app = createApp();
    app.use(sec);
    app.get("/boom", () => {
      throw new Error("secret internals");
    });
    // Express reads its "env" when a request STARTS, so the setting applied
    // by the first request protects every request after it.
    await request(app).get("/warm-up");
    const res = await request(app).get("/boom");
    expect(res.status).toBe(500);
    expect(res.text).not.toContain("secret internals");
  });

  it("protect() sets Express to production before the first request in strict mode", () => {
    const app = createApp();
    websec.protect(
      app,
      () => undefined,
      { logging: { logger: captureLogger().logger } },
      { env: strictEnv, warn: () => undefined },
    );
    expect(app.get("env")).toBe("production");
  });

  it("logs CORS_BLOCKED once per origin, not on every request", async () => {
    const { app, entries } = makeApp(createApp, {}, (a) => a.get("/d", (_req, res) => res.end()));
    for (let i = 0; i < 3; i++) await request(app).get("/d").set("Origin", "https://evil.example");
    await request(app).get("/d").set("Origin", "https://other.example");
    const reasons = blocked(entries).map((e) => e.reason);
    expect(reasons).toEqual(["CORS_BLOCKED", "CORS_BLOCKED"]);
  });

  it("does not reflect body-parser messages in strict mode", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, echo, strictEnv);
    const res = await request(app)
      .post("/echo")
      .set("Content-Type", "application/json; charset=evil<b>")
      .send('{"a":1}');
    expect(res.status).toBe(415);
    expect(res.text.toLowerCase()).not.toContain("evil");
  });

  it("logs only safe error fields (no nested config with credentials)", async () => {
    const { app, entries } = makeApp(
      createApp,
      {},
      (a) =>
        a.get("/axios", () => {
          throw Object.assign(new Error("request failed"), {
            config: { headers: { Authorization: "Bearer leaked-token" } },
          });
        }),
      strictEnv,
    );
    await request(app).get("/axios");
    expect(JSON.stringify(entries)).not.toContain("leaked-token");
    expect(JSON.stringify(entries)).toContain("request failed");
  });

  it("fails closed when getSessionIdentifier returns nothing", async () => {
    const { app } = makeApp(
      createApp,
      { csrf: { getSessionIdentifier: () => undefined as unknown as string } },
      (a, sec) => {
        a.get("/csrf-token", sec.csrfRoute());
        a.post("/submit", (_req, res) => res.json({ ok: true }));
      },
    );
    const agent = request.agent(app);
    const token = ((await agent.get("/csrf-token")).body as { csrfToken: string }).csrfToken;
    const res = await agent.post("/submit").set("x-csrf-token", token).send({});
    expect(res.status).toBe(403);
  });
});

describe("startup warnings from the review", () => {
  it("warns when sanitizing is on but websec does not parse bodies", () => {
    const warnings: string[] = [];
    websec({ bodyLimit: { enabled: false } }, { env: testEnv, warn: (m) => warnings.push(m) });
    expect(warnings.some((m) => m.includes("bodyLimit"))).toBe(true);
  });
});

describe("JWT age limit from the review", () => {
  it("rejects a validly signed token whose lifetime is longer than jwt.expiresIn", async () => {
    websec({}, { env: testEnv, warn: () => undefined });
    const key = new TextEncoder().encode(STRONG);
    const longLived = await new SignJWT({ sub: "u" })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt(Math.floor(Date.now() / 1000) - 3600)
      .setExpirationTime("30d")
      .sign(key);
    await expect(verifyToken(longLived)).rejects.toBeInstanceOf(TokenError);
    const noIat = await new SignJWT({ sub: "u" })
      .setProtectedHeader({ alg: "HS256" })
      .setExpirationTime("5m")
      .sign(key);
    await expect(verifyToken(noIat)).rejects.toBeInstanceOf(TokenError);
  });
});
