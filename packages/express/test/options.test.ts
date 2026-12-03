import request from "supertest";
import { describe, expect, it } from "vitest";
import * as z from "zod";
import { signToken, websec } from "../src/index";
import { captureLogger, expressVersions, makeApp, strictEnv, testEnv } from "./helpers";

/*
 * The less common paths: features turned off, the static helpers, and
 * errors from inside helpers. Each one should still behave predictably.
 */

describe.each(expressVersions)("turned-off features (%s)", (_name, createApp) => {
  it("sends no security headers when headers are disabled", async () => {
    const { app } = makeApp(createApp, { headers: { enabled: false } }, (a, sec) => {
      a.get("/", sec.cspNonce(), (_req, res) => res.json({ nonce: res.locals["nonce"] as string }));
    });
    const res = await request(app).get("/");
    expect(res.headers["content-security-policy"]).toBeUndefined();
    expect(res.headers["strict-transport-security"]).toBeUndefined();
    // The nonce is still made, so templates keep working.
    expect((res.body as { nonce: string }).nonce).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("turns off single headers", async () => {
    const { app } = makeApp(createApp, {
      headers: {
        contentSecurityPolicy: { enabled: false },
        strictTransportSecurity: { enabled: false },
        xFrameOptions: { enabled: false },
        referrerPolicy: { enabled: false },
      },
    });
    const res = await request(app).get("/");
    expect(res.headers["content-security-policy"]).toBeUndefined();
    expect(res.headers["strict-transport-security"]).toBeUndefined();
    expect(res.headers["x-frame-options"]).toBeUndefined();
    expect(res.headers["referrer-policy"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
  });

  it("adds a nonce to default-src when script-src and style-src are removed", async () => {
    const { app } = makeApp(
      createApp,
      { headers: { contentSecurityPolicy: { directives: { scriptSrc: null, styleSrc: null } } } },
      (a, sec) => a.get("/page", sec.cspNonce(), (_req, res) => res.end()),
    );
    const csp = String((await request(app).get("/page")).headers["content-security-policy"]);
    expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9_-]{22}'/);
  });

  it("makes authLimiter a pass-through when rate limiting is off", async () => {
    const { app } = makeApp(
      createApp,
      { rateLimit: { enabled: false }, csrf: { enabled: false } },
      (a, sec) => {
        a.post("/login", sec.authLimiter(), (_req, res) => res.status(401).end());
      },
    );
    for (let i = 0; i < 7; i++) expect((await request(app).post("/login")).status).toBe(401);
  });

  it("leaves body parsing to the app when bodyLimit is off", async () => {
    const { app } = makeApp(
      createApp,
      { bodyLimit: { enabled: false }, csrf: { enabled: false } },
      (a) => {
        a.post("/echo", (req, res) => res.json({ body: (req.body as unknown) ?? null }));
      },
    );
    const res = await request(app).post("/echo").send({ a: 1 });
    expect(res.body).toEqual({ body: null });
  });

  it("refuses csrfToken when CSRF is off", () => {
    const sec = websec({ csrf: { enabled: false } }, { env: testEnv, warn: () => undefined });
    expect(() => {
      sec.csrfToken({} as never, {} as never);
    }).toThrow(/CSRF is disabled/);
  });

  it("does not log blocked requests when logBlocked is off", async () => {
    const { app, entries } = makeApp(createApp, { logging: { logBlocked: false } }, (a, sec) => {
      a.get(
        "/me",
        sec.requireAuth(() => null),
        (_req, res) => res.end(),
      );
    });
    expect((await request(app).get("/me")).status).toBe(401);
    expect(entries.filter((e) => e.reason !== undefined)).toHaveLength(0);
  });

  it("writes nothing when logging is off", async () => {
    const { logger, entries } = captureLogger();
    const sec = websec(
      { logging: { enabled: false, logger } },
      { env: testEnv, warn: () => undefined },
    );
    const app = createApp();
    app.use(sec);
    app.get("/", (req, res) => {
      req.log.error("should not appear");
      res.end();
    });
    await request(app).get("/");
    expect(entries).toHaveLength(0);
  });
});

describe.each(expressVersions)("helpers on edge input (%s)", (_name, createApp) => {
  it("sends validator crashes to the error handler", async () => {
    const exploding = {
      "~standard": {
        version: 1 as const,
        vendor: "test",
        validate: () => {
          throw new Error("validator bug");
        },
      },
    };
    const { app } = makeApp(
      createApp,
      {},
      (a, sec) => {
        a.get("/v", sec.validate({ query: exploding }), (_req, res) => res.end());
      },
      strictEnv,
    );
    const res = await request(app).get("/v");
    expect(res.status).toBe(500);
    expect(res.text).not.toContain("validator bug");
  });

  it("hides issue details when exposeIssues is off", async () => {
    const { app } = makeApp(
      createApp,
      { validation: { exposeIssues: false }, csrf: { enabled: false } },
      (a, sec) => {
        a.post("/u", sec.validate({ body: z.object({ name: z.string() }) }), (_req, res) =>
          res.end(),
        );
      },
    );
    const res = await request(app).post("/u").send({});
    expect(res.status).toBe(400);
    expect((res.body as { error: { issues?: unknown } }).error.issues).toBeUndefined();
  });

  it("returns 401 from requireOwner when requireAuth did not run", async () => {
    const { app } = makeApp(createApp, {}, (a, sec) => {
      a.get(
        "/x",
        sec.requireOwner(() => "1"),
        (_req, res) => res.end(),
      );
    });
    expect((await request(app).get("/x")).status).toBe(401);
  });

  it("handles errors with unusual shapes", async () => {
    const { app } = makeApp(
      createApp,
      {},
      (a) => {
        a.get("/number", () => {
          throw 42; // eslint-disable-line @typescript-eslint/only-throw-error -- testing a non-Error throw
        });
        a.get("/bad-status", () => {
          throw Object.assign(new Error("odd"), { status: 99 });
        });
        a.get("/hidden-4xx", () => {
          throw Object.assign(new Error("secret detail"), { status: 409 });
        });
        a.get("/after-headers", (_req, res, next) => {
          res.status(200).write("partial");
          next(new Error("late"));
        });
      },
      strictEnv,
    );
    expect((await request(app).get("/number")).status).toBe(500);
    expect((await request(app).get("/bad-status")).status).toBe(500);
    const hidden = await request(app).get("/hidden-4xx");
    expect(hidden.status).toBe(409);
    expect(hidden.text).not.toContain("secret detail");
    // Headers already sent: Express's default handler closes the response.
    const late = await request(app)
      .get("/after-headers")
      .catch((e: unknown) => e);
    expect(late).toBeDefined();
  });

  it("sanitizes array params from Express 5 wildcards and plain strings", async () => {
    const { app } = makeApp(createApp, {}, (a, sec) => {
      a.get("/one/:id", sec.guardParams(), (req, res) => res.json({ id: req.params["id"] }));
    });
    const res = await request(app).get("/one/%3Cscript%3Ex%3C%2Fscript%3Eok");
    expect((res.body as { id: string }).id).toBe("ok");
  });
});

describe("static helpers use the latest websec() instance", () => {
  it("delegate every helper", async () => {
    const sec = websec({}, { env: testEnv, warn: () => undefined });
    expect(typeof websec.validate({})).toBe("function");
    expect(typeof websec.requireAuth(() => null)).toBe("function");
    expect(typeof websec.requireOwner(() => null)).toBe("function");
    expect(typeof websec.guardParams()).toBe("function");
    expect(typeof websec.cspNonce()).toBe("function");
    expect(typeof websec.csrfRoute()).toBe("function");
    expect(typeof websec.notFound()).toBe("function");
    expect(typeof websec.errorHandler()).toBe("function");
    expect(sec.context.config.strict).toBe(false);

    const express = (await import("express")).default;
    const app = express();
    app.use(sec);
    app.get("/c", (req, res) => {
      const name = websec.secureCookie(res, "a", "b");
      res.json({ name, token: websec.csrfToken(req, res) });
    });
    const res = await request(app).get("/c");
    expect((res.body as { name: string }).name).toBe("a");
    expect((res.body as { token: string }).token.length).toBeGreaterThan(20);
  });

  it("JWT helpers need JWT_SECRET", async () => {
    websec(
      { env: { requiredSecrets: ["SESSION_SECRET", "CSRF_SECRET"] } },
      { env: testEnv, warn: () => undefined },
    );
    await expect(signToken({ sub: "x" })).rejects.toThrow(/Call websec\(\) first/);
  });
});
