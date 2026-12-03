import request from "supertest";
import { describe, expect, it } from "vitest";
import * as z from "zod";
import { blocked, expressVersions, makeApp } from "./helpers";

const user = z.object({ name: z.string().min(1), age: z.number().int().min(0) });

describe.each(expressVersions)("validate (%s)", (_name, createApp) => {
  const build = (config = {}) =>
    makeApp(createApp, { csrf: { enabled: false }, ...config }, (a, sec) => {
      a.post("/users", sec.validate({ body: user }), (req, res) =>
        res.json({ body: req.body as unknown }),
      );
      a.get(
        "/search",
        sec.validate({ query: z.object({ page: z.coerce.number().int().min(1) }) }),
        (req, res) => res.json({ query: req.query }),
      );
      a.get(
        "/users/:id",
        sec.validate({ params: z.object({ id: z.string().regex(/^\d+$/) }) }),
        (req, res) => res.json({ id: req.params["id"] }),
      );
    });

  it("passes valid data and strips unknown fields", async () => {
    const { app } = build();
    const res = await request(app).post("/users").send({ name: "Ada", age: 36, isAdmin: true });
    expect(res.status).toBe(200);
    expect((res.body as { body: unknown }).body).toEqual({ name: "Ada", age: 36 });
  });

  it("rejects invalid and missing fields with a consistent shape", async () => {
    const { app, entries } = build();
    const res = await request(app).post("/users").send({ age: -1 });
    expect(res.status).toBe(400);
    const error = (res.body as { error: { code: string; requestId: string; issues: unknown[] } })
      .error;
    expect(error.code).toBe("VALIDATION_FAILED");
    expect(error.requestId).toBe(res.headers["x-request-id"]);
    expect(error.issues).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ location: "body", path: "name" }),
        expect.objectContaining({ location: "body", path: "age" }),
      ]),
    );
    expect(blocked(entries)[0]?.reason).toBe("VALIDATION_FAILED");
  });

  it("hides issues when exposeIssues is false", async () => {
    const { app } = build({ validation: { exposeIssues: false } });
    const res = await request(app).post("/users").send({});
    expect((res.body as { error: Record<string, unknown> }).error["issues"]).toBeUndefined();
  });

  it("rejects unknown fields when stripUnknown is false", async () => {
    const { app } = build({ validation: { stripUnknown: false } });
    const res = await request(app).post("/users").send({ name: "Ada", age: 1, isAdmin: true });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).toContain("isAdmin");
  });

  it("replaces req.query with the parsed values", async () => {
    const { app } = build();
    const res = await request(app).get("/search?page=3");
    expect((res.body as { query: unknown }).query).toEqual({ page: 3 });
    expect((await request(app).get("/search?page=0")).status).toBe(400);
  });

  it("validates route params", async () => {
    const { app } = build();
    expect((await request(app).get("/users/12")).status).toBe(200);
    expect((await request(app).get("/users/abc")).status).toBe(400);
  });
});
