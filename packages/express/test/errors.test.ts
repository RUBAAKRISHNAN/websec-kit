import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp, strictEnv } from "./helpers";

describe.each(expressVersions)("errorHandler (%s)", (_name, createApp) => {
  const routes = (a: import("express").Express) => {
    a.get("/error", () => {
      throw new Error("SELECT * FROM users -- internal detail");
    });
    a.get("/string", () => {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- testing a non-Error throw on purpose
      throw "just a string";
    });
    a.get("/teapot", () => {
      throw Object.assign(new Error("I am a teapot"), { status: 418, expose: true });
    });
    a.get("/next", (_req, _res, next) => {
      next(new Error("passed to next"));
    });
  };

  it("hides internal messages and stacks in strict mode, with the request id", async () => {
    const { app, entries } = makeApp(createApp, {}, routes, strictEnv);
    const res = await request(app).get("/error");
    expect(res.status).toBe(500);
    expect(res.body).toEqual({
      error: {
        code: "INTERNAL_ERROR",
        message: "Internal server error",
        requestId: res.headers["x-request-id"],
      },
    });
    expect(res.text).not.toContain("SELECT");
    expect(res.text).not.toContain("errors.test");
    // The real error is logged for the developer.
    expect(JSON.stringify(entries)).toContain("SELECT * FROM users");
  });

  it("shows the message (never the stack) in development", async () => {
    const { app } = makeApp(createApp, {}, routes);
    const res = await request(app).get("/next");
    expect((res.body as { error: { message: string } }).error.message).toBe("passed to next");
    expect(res.text).not.toContain("at ");
  });

  it("handles thrown non-Error values", async () => {
    const { app } = makeApp(createApp, {}, routes, strictEnv);
    const res = await request(app).get("/string");
    expect(res.status).toBe(500);
    expect(res.text).not.toContain("just a string");
  });

  it("keeps explicit client errors that are marked safe to show", async () => {
    const { app } = makeApp(createApp, {}, routes, strictEnv);
    const res = await request(app).get("/teapot");
    expect(res.status).toBe(418);
    expect((res.body as { error: { message: string } }).error.message).toBe("I am a teapot");
  });

  it("returns JSON 404s", async () => {
    const { app } = makeApp(createApp, {}, routes, strictEnv);
    const res = await request(app).get("/nope?x=1");
    expect(res.status).toBe(404);
    expect((res.body as { error: { code: string } }).error.code).toBe("NOT_FOUND");
  });
});
