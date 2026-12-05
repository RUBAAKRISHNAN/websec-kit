import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { resolveConfig, type WebsecUserConfig } from "@websec-kit/core";
import { websec } from "../src/index";
import { expressVersions, makeApp, testEnv } from "./helpers";

describe.each(expressVersions)("rateLimit.global.skip (%s)", (_name, createApp) => {
  const routes = (a: express.Express) => {
    a.get("/assets/app.css", (_req, res) => res.type("css").send("body{}"));
    a.get("/page", (_req, res) => res.send("page"));
  };

  it("by default, asset requests count toward the global limit", async () => {
    const { app } = makeApp(createApp, { rateLimit: { global: { limit: 3 } } }, routes);
    for (let i = 0; i < 3; i++) await request(app).get("/assets/app.css");
    expect((await request(app).get("/page")).status).toBe(429);
  });

  it("skips what the function selects; every other route stays limited", async () => {
    const config: WebsecUserConfig = {
      rateLimit: { global: { limit: 3, skip: (req) => (req.url ?? "").startsWith("/assets/") } },
    };
    const { app } = makeApp(createApp, config, routes);
    for (let i = 0; i < 10; i++) {
      const res = await request(app).get("/assets/app.css");
      expect(res.status).toBe(200);
      // Skipped requests still get every security header.
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
    }
    const pages = [];
    for (let i = 0; i < 4; i++) pages.push((await request(app).get("/page")).status);
    expect(pages).toEqual([200, 200, 200, 429]);
  });

  it("only an exact true skips (a truthy string does not)", async () => {
    const config = {
      rateLimit: { global: { limit: 1, skip: () => "yes" as unknown as boolean } },
    };
    const { app } = makeApp(createApp, config, routes);
    await request(app).get("/page");
    expect((await request(app).get("/page")).status).toBe(429);
  });

  it("counts the request when skip throws (fails closed, no 500)", async () => {
    const config: WebsecUserConfig = {
      rateLimit: {
        global: {
          limit: 1,
          skip: () => {
            throw new Error("boom");
          },
        },
      },
    };
    const { app } = makeApp(createApp, config, routes);
    expect((await request(app).get("/page")).status).toBe(200);
    expect((await request(app).get("/page")).status).toBe(429);
  });
});

describe("rateLimit.global.skip config", () => {
  const resolve = (config: unknown) => () =>
    resolveConfig(config as WebsecUserConfig, { env: testEnv });
  it("has no default", () => {
    expect(resolveConfig({}, { env: testEnv }).rateLimit.global.skip).toBeUndefined();
  });
  it("must be a function", () => {
    expect(resolve({ rateLimit: { global: { skip: "/assets/*" } } })).toThrow(/rateLimit\.global\.skip/);
  });
  it("does not exist on the auth limiter", () => {
    expect(resolve({ rateLimit: { authRoutes: { skip: () => true } } })).toThrow(/authRoutes/);
  });
});

describe("documented pattern: static files before websec()", () => {
  it("assets don't count, keep nosniff, and dynamic routes stay limited", async () => {
    const dir = mkdtempSync(join(tmpdir(), "websec-static-"));
    writeFileSync(join(dir, "app.css"), "body{}");
    const app = express();
    app.disable("x-powered-by");
    app.use(
      express.static(dir, {
        setHeaders: (res) => res.setHeader("X-Content-Type-Options", "nosniff"),
      }),
    );
    const sec = websec({ rateLimit: { global: { limit: 2 } }, logging: { level: "silent" } }, { env: testEnv });
    app.use(sec);
    app.get("/page", (_req, res) => res.send("page"));
    for (let i = 0; i < 10; i++) {
      const res = await request(app).get("/app.css");
      expect(res.status).toBe(200);
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
      expect(res.headers["x-powered-by"]).toBeUndefined();
    }
    const pages = [];
    for (let i = 0; i < 3; i++) pages.push((await request(app).get("/page")).status);
    expect(pages).toEqual([200, 200, 429]);
  });
});
