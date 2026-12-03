import request from "supertest";
import { describe, expect, it } from "vitest";
import { WebsecConfigError } from "@websec-kit/core";
import { websec } from "../src/index";
import { captureLogger, expressVersions, makeApp, strictEnv } from "./helpers";

describe("startup", () => {
  it("fails with a clear error when secrets are missing in strict mode", () => {
    expect(() => websec({}, { env: { NODE_ENV: "production" }, warn: () => undefined })).toThrow(
      /SESSION_SECRET is not set/,
    );
  });

  it("fails when a secret is too short, without printing it", () => {
    const error = (() => {
      try {
        websec(
          {},
          { env: { ...strictEnv, JWT_SECRET: "short-secret-value" }, warn: () => undefined },
        );
      } catch (e) {
        return e;
      }
      return undefined;
    })();
    expect(error).toBeInstanceOf(WebsecConfigError);
    expect((error as Error).message).not.toContain("short-secret-value");
  });

  it("treats an unset NODE_ENV as strict and says so", () => {
    expect(() => websec({}, { env: {}, warn: () => undefined })).toThrow(/NODE_ENV is not set/);
  });

  it("starts with warnings in development", () => {
    const warnings: string[] = [];
    const stack = websec({}, { env: { NODE_ENV: "development" }, warn: (m) => warnings.push(m) });
    expect(stack.length).toBeGreaterThan(5);
    expect(warnings).toHaveLength(3);
  });
});

describe.each(expressVersions)("proxy warnings (%s)", (_name, createApp) => {
  const route = (a: import("express").Express) => a.get("/", (_req, res) => res.end());

  it("warns once when strict, trustProxy is false and a forwarded header arrives", async () => {
    const { app, entries } = makeApp(createApp, {}, route, strictEnv);
    await request(app).get("/").set("X-Forwarded-For", "203.0.113.9");
    await request(app).get("/").set("X-Forwarded-For", "203.0.113.9");
    const warns = entries.filter((e) => e.level === 40 && String(e.msg).includes("trustProxy"));
    expect(warns).toHaveLength(1);
  });

  it("warns once when trustProxy is set but no forwarded header arrives", async () => {
    const { app, entries } = makeApp(createApp, { trustProxy: 1 }, route);
    for (let i = 0; i < 51; i++) await request(app).get("/");
    const warns = entries.filter((e) => e.level === 40 && String(e.msg).includes("trustProxy"));
    expect(warns).toHaveLength(1);
  });

  it("reuses a provided logger with config redaction applied", async () => {
    const { logger, entries } = captureLogger();
    const sec = websec({ logging: { logger } }, { env: strictEnv, warn: () => undefined });
    const app = createApp();
    app.use(sec);
    app.get("/", (req, res) => {
      req.log.info({ req: { headers: { authorization: "Bearer abc" } } }, "manual");
      res.end();
    });
    await request(app).get("/");
    expect(JSON.stringify(entries)).not.toContain("Bearer abc");
  });
});
