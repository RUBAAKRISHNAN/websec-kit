import request from "supertest";
import { describe, expect, it } from "vitest";
import { blocked, expressVersions, makeApp, strictEnv } from "./helpers";

/** Express 5 types allow string[] params (wildcards); ours are plain strings. */
const idParam = (req: import("express").Request): string => {
  const value = req.params["id"];
  return typeof value === "string" ? value : "";
};

interface Doc {
  ownerId: string;
}
const docs = new Map<string, Doc>([
  ["1", { ownerId: "alice" }],
  ["2", { ownerId: "bob" }],
]);

describe.each(expressVersions)("requireAuth and requireOwner (%s)", (_name, createApp) => {
  const build = (config = {}) =>
    makeApp(
      createApp,
      config,
      (a, sec) => {
        const auth = sec.requireAuth(async (req) => {
          await Promise.resolve();
          const name = req.headers["x-user"];
          if (name === "explode") throw new Error("token db password=hunter2");
          return typeof name === "string" ? { id: name } : null;
        });
        a.get(
          "/docs/:id",
          auth,
          sec.requireOwner(async (req) => {
            await Promise.resolve();
            const id = idParam(req);
            if (id === "fail") throw new Error("db connection string postgres://x:y@z");
            return docs.get(id)?.ownerId;
          }),
          (_req, res) => res.json({ ok: true }),
        );
        a.get(
          "/sync/:id",
          auth,
          sec.requireOwner((req) => docs.get(idParam(req))?.ownerId),
          (_req, res) => res.json({ ok: true }),
        );
        a.get("/me", auth, (req, res) => res.json({ user: req.user }));
      },
      strictEnv,
    );

  it("sets req.user for an authenticated request", async () => {
    const { app } = build();
    const res = await request(app).get("/me").set("x-user", "alice");
    expect(res.body).toEqual({ user: { id: "alice" } });
  });

  it("returns 401 without a user and when verification throws, without details", async () => {
    const { app, entries } = build();
    const none = await request(app).get("/me");
    expect(none.status).toBe(401);
    expect((none.body as { error: { code: string } }).error.code).toBe("AUTH_REQUIRED");
    const thrown = await request(app).get("/me").set("x-user", "explode");
    expect(thrown.status).toBe(401);
    expect(thrown.text).not.toContain("hunter2");
    expect(blocked(entries).map((e) => e.reason)).toEqual(["AUTH_REQUIRED", "AUTH_REQUIRED"]);
  });

  it("lets the owner through (async and sync lookups)", async () => {
    const { app } = build();
    expect((await request(app).get("/docs/1").set("x-user", "alice")).status).toBe(200);
    expect((await request(app).get("/sync/1").set("x-user", "alice")).status).toBe(200);
  });

  it("returns 403 to another user and logs FORBIDDEN_OWNER", async () => {
    const { app, entries } = build();
    const res = await request(app).get("/docs/2").set("x-user", "alice");
    expect(res.status).toBe(403);
    expect((res.body as { error: { code: string } }).error.code).toBe("FORBIDDEN_OWNER");
    expect(blocked(entries)[0]?.reason).toBe("FORBIDDEN_OWNER");
  });

  it("returns 404 for a missing resource, or 403 when configured", async () => {
    expect((await request(build().app).get("/docs/99").set("x-user", "alice")).status).toBe(404);
    const hidden = build({ access: { missingResourceStatus: 403 } });
    expect((await request(hidden.app).get("/docs/99").set("x-user", "alice")).status).toBe(403);
  });

  it("does not leak details when the lookup fails", async () => {
    const { app } = build();
    const res = await request(app).get("/docs/fail").set("x-user", "alice");
    expect(res.status).toBe(500);
    expect(res.text).not.toContain("postgres");
  });
});
