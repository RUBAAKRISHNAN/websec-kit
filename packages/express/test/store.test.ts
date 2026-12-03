import type { RateLimitStoreContext, RateLimitStoreLike, WebsecUserConfig } from "@websec-kit/core";
import { WebsecConfigError } from "@websec-kit/core";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { websec } from "../src/index";
import { captureLogger, expressVersions, makeApp, strictEnv, testEnv } from "./helpers";

/**
 * A tiny store that keeps counts in a Map shared by every instance made
 * from the same factory: it plays the role of Redis shared by two servers.
 */
function sharedStore() {
  const counts = new Map<string, number>();
  const seenKeys: string[] = [];
  const made: RateLimitStoreContext[] = [];
  let failing = false;
  const factory = (context: RateLimitStoreContext): RateLimitStoreLike => {
    made.push(context);
    return {
      localKeys: false,
      increment(key: string) {
        if (failing) throw new Error("connection refused redis://user:pw@cache:6379");
        seenKeys.push(key);
        const totalHits = (counts.get(key) ?? 0) + 1;
        counts.set(key, totalHits);
        return { totalHits, resetTime: new Date(Date.now() + context.windowMs) };
      },
      decrement(key: string) {
        counts.set(key, Math.max(0, (counts.get(key) ?? 0) - 1));
      },
      resetKey(key: string) {
        counts.delete(key);
      },
    };
  };
  return {
    factory,
    made,
    seenKeys,
    fail: (value: boolean) => {
      failing = value;
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe.each(expressVersions)("shared rate-limit store (%s)", (_name, createApp) => {
  const routes = (a: import("express").Express, sec: import("../src/index").WebsecStack) => {
    a.get("/ping", (_req, res) => res.send("pong"));
    a.post("/login", sec.authLimiter(), (_req, res) => res.status(401).end());
    a.post("/reset", sec.authLimiter(), (_req, res) => res.status(202).end());
  };
  const config = (
    factory: ReturnType<typeof sharedStore>["factory"],
    extra: WebsecUserConfig = {},
  ) => ({
    csrf: { enabled: false },
    ...extra,
    rateLimit: {
      ...extra.rateLimit,
      store: factory,
      global: { limit: 3, ...extra.rateLimit?.global },
    },
  });

  it("shares one count between two server instances", async () => {
    const store = sharedStore();
    const one = makeApp(createApp, config(store.factory), routes).app;
    const two = makeApp(createApp, config(store.factory), routes).app;
    expect((await request(one).get("/ping")).status).toBe(200);
    expect((await request(two).get("/ping")).status).toBe(200);
    expect((await request(one).get("/ping")).status).toBe(200);
    expect((await request(two).get("/ping")).status).toBe(429);
  });

  it("gives global and auth limiters separate prefixes, and one auth counter for all auth routes", async () => {
    const store = sharedStore();
    const { app } = makeApp(
      createApp,
      config(store.factory, { rateLimit: { global: { limit: 100 } } }),
      routes,
    );
    expect(store.made.map((m) => m.name).sort()).toEqual(["auth", "global"]);
    expect(store.made.find((m) => m.name === "auth")?.prefix).toBe("websec:auth:");
    for (let i = 0; i < 3; i++) expect((await request(app).post("/login")).status).toBe(401);
    for (let i = 0; i < 2; i++) expect((await request(app).post("/reset")).status).toBe(202);
    // 6th auth attempt, on either route, is refused.
    expect((await request(app).post("/reset")).status).toBe(429);
    expect(store.seenKeys.some((k) => k.startsWith("websec:global:"))).toBe(true);
    expect(store.seenKeys.some((k) => k.startsWith("websec:auth:"))).toBe(true);
  });

  it("still can't be dodged with a spoofed X-Forwarded-For", async () => {
    const store = sharedStore();
    const { app } = makeApp(createApp, config(store.factory), routes);
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) {
      codes.push(
        (
          await request(app)
            .get("/ping")
            .set("X-Forwarded-For", `198.51.100.${String(i)}`)
        ).status,
      );
    }
    expect(codes).toEqual([200, 200, 200, 429, 429]);
  });

  it("allows requests through by default when the global store fails, logging at most once a minute", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const store = sharedStore();
    const { app, entries } = makeApp(createApp, config(store.factory), routes);
    store.fail(true);
    for (let i = 0; i < 5; i++) expect((await request(app).get("/ping")).status).toBe(200);
    const storeLogs = () => entries.filter((e) => String(e.msg).includes("rate-limit store"));
    expect(storeLogs()).toHaveLength(1);
    expect(JSON.stringify(storeLogs())).not.toContain("user:pw");
    vi.setSystemTime(Date.now() + 61_000);
    await request(app).get("/ping");
    expect(storeLogs()).toHaveLength(2);
  });

  it("blocks login attempts with 503 by default when the auth store fails", async () => {
    const store = sharedStore();
    const { app } = makeApp(
      createApp,
      config(store.factory, { rateLimit: { global: { enabled: false } } }),
      routes,
    );
    store.fail(true);
    const res = await request(app).post("/login");
    expect(res.status).toBe(503);
    expect((res.body as { error: { code: string } }).error.code).toBe("RATE_LIMIT_UNAVAILABLE");
    expect(res.text).not.toContain("redis");
  });

  it("follows onStoreError when it is set the other way round", async () => {
    const store = sharedStore();
    const { app } = makeApp(
      createApp,
      config(store.factory, {
        rateLimit: { global: { onStoreError: "block" }, authRoutes: { onStoreError: "allow" } },
      }),
      routes,
    );
    store.fail(true);
    expect((await request(app).get("/ping")).status).toBe(503);
    expect((await request(app).post("/login")).status).toBe(503); // the global limiter runs first
  });

  it("lets auth through when its onStoreError is allow", async () => {
    const store = sharedStore();
    const { app } = makeApp(
      createApp,
      config(store.factory, {
        rateLimit: { global: { enabled: false }, authRoutes: { onStoreError: "allow" } },
      }),
      routes,
    );
    store.fail(true);
    expect((await request(app).post("/login")).status).toBe(401);
  });
});

describe("store shape checks at startup", () => {
  const start = (store: unknown) => () =>
    websec(
      { rateLimit: { store: store as never }, logging: { logger: captureLogger().logger } },
      { env: testEnv, warn: () => undefined },
    );

  it("rejects a store object instead of a factory", () => {
    const object = { increment: () => 1, decrement: () => 0, resetKey: () => 0 };
    expect(start(object)).toThrow(/factory/);
  });

  it("names the missing method when the factory returns a bad store", () => {
    const error = (() => {
      try {
        start(() => ({ decrement: () => 0, resetKey: () => 0 }))();
      } catch (e) {
        return e;
      }
      return undefined;
    })();
    expect(error).toBeInstanceOf(WebsecConfigError);
    expect((error as Error).message).toMatch(/rateLimit\.store.*increment/s);
  });

  it("rejects a factory that returns nothing", () => {
    expect(start(() => undefined)).toThrow(/rateLimit\.store/);
  });

  it("logs the per-process note once in strict mode when no store is set", () => {
    const warnings: string[] = [];
    websec(
      { logging: { logger: captureLogger().logger } },
      { env: strictEnv, warn: (m) => warnings.push(m) },
    );
    expect(warnings.filter((m) => m.includes("Rate limits are per-process"))).toHaveLength(1);
  });
});
