import request from "supertest";
import { describe, expect, it } from "vitest";
import type { WebsecUserConfig } from "@websec-kit/core";
import { blocked, expressVersions, makeApp } from "./helpers";

type Agent = ReturnType<typeof request.agent>;

async function getToken(agent: Agent): Promise<string> {
  const res = await agent.get("/csrf-token");
  expect(res.status).toBe(200);
  return (res.body as { csrfToken: string }).csrfToken;
}

describe.each(expressVersions)("CSRF (%s)", (_name, createApp) => {
  const build = (config: WebsecUserConfig = {}) =>
    makeApp(createApp, config, (a, sec) => {
      a.get("/csrf-token", sec.csrfRoute());
      a.post("/submit", (_req, res) => res.json({ ok: true }));
      a.get("/submit", (_req, res) => res.json({ ok: true }));
      a.options("/submit", (_req, res) => res.sendStatus(204));
      a.post("/api/webhooks", (_req, res) => res.json({ ok: true }));
      a.post("/api/hooks/:name", (_req, res) => res.json({ ok: true }));
      a.post("/api/hooksx", (_req, res) => res.json({ ok: true }));
    });

  it("blocks a POST without a token and logs it", async () => {
    const { app, entries } = build();
    const agent = request.agent(app);
    await getToken(agent);
    const res = await agent.post("/submit").send({ a: 1 });
    expect(res.status).toBe(403);
    expect((res.body as { error: { code: string } }).error.code).toBe("CSRF_INVALID");
    expect(blocked(entries).map((e) => e.reason)).toEqual(["CSRF_INVALID"]);
  });

  it("accepts a POST with a valid token", async () => {
    const { app } = build();
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/submit").set("x-csrf-token", token).send({ a: 1 });
    expect(res.status).toBe(200);
  });

  it("rejects a token that belongs to another browser", async () => {
    const { app } = build();
    const alice = request.agent(app);
    const mallory = request.agent(app);
    await getToken(alice);
    const malloryToken = await getToken(mallory);
    const res = await alice.post("/submit").set("x-csrf-token", malloryToken).send({});
    expect(res.status).toBe(403);
  });

  it("rejects a reused token once the browser's id cookie changes", async () => {
    const { app } = build();
    const first = await request(app).get("/csrf-token");
    const token = (first.body as { csrfToken: string }).csrfToken;
    const firstCookies = first.headers["set-cookie"] as unknown as string[];
    const csrfCookie = firstCookies.find((c) => c.includes("websec.csrf"))?.split(";")[0] ?? "";
    const second = await request(app).get("/csrf-token");
    const secondCookies = second.headers["set-cookie"] as unknown as string[];
    const otherSid = secondCookies.find((c) => c.includes("websec.sid"))?.split(";")[0] ?? "";
    const res = await request(app)
      .post("/submit")
      .set("Cookie", `${csrfCookie}; ${otherSid}`)
      .set("x-csrf-token", token)
      .send({});
    expect(res.status).toBe(403);
  });

  it.each(["get", "head", "options"] as const)(
    "lets %s through without a token",
    async (method) => {
      const { app } = build();
      const res = await request(app)[method]("/submit");
      expect(res.status).toBeLessThan(300);
    },
  );

  it("skips configured paths only (exact and prefix)", async () => {
    const { app } = build({ csrf: { ignorePaths: ["/api/webhooks", "/api/hooks/*"] } });
    expect((await request(app).post("/api/webhooks").send({})).status).toBe(200);
    expect((await request(app).post("/api/hooks/github").send({})).status).toBe(200);
    expect((await request(app).post("/api/hooksx").send({})).status).toBe(403);
    expect((await request(app).post("/api/webhooks/../../submit").send({})).status).toBe(403);
  });

  it("blocks a cross-site form post that carries the victim's cookies", async () => {
    const { app } = build();
    const victim = request.agent(app);
    await getToken(victim);
    const res = await victim
      .post("/submit")
      .set("Origin", "https://evil.example")
      .type("form")
      .send("amount=1000&to=mallory");
    expect(res.status).toBe(403);
  });

  it("binds tokens to the app's own session when getSessionIdentifier is given", async () => {
    const { app } = build({
      csrf: { getSessionIdentifier: (req) => String(req.headers["x-session"] ?? "") },
    });
    const agent = request.agent(app);
    const res = await agent.get("/csrf-token").set("x-session", "s1");
    const token = (res.body as { csrfToken: string }).csrfToken;
    expect(res.headers["set-cookie"]?.toString()).not.toContain("websec.sid");
    const same = await agent
      .post("/submit")
      .set("x-session", "s1")
      .set("x-csrf-token", token)
      .send({});
    expect(same.status).toBe(200);
    const other = await agent
      .post("/submit")
      .set("x-session", "s2")
      .set("x-csrf-token", token)
      .send({});
    expect(other.status).toBe(403);
  });

  it("can be turned off", async () => {
    const { app } = build({ csrf: { enabled: false } });
    expect((await request(app).post("/submit").send({})).status).toBe(200);
  });
});
