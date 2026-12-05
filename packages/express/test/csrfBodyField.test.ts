import request from "supertest";
import { describe, expect, it } from "vitest";
import { resolveConfig, type WebsecUserConfig } from "@websec-kit/core";
import { expressVersions, makeApp, testEnv } from "./helpers";

type Agent = ReturnType<typeof request.agent>;

async function getToken(agent: Agent): Promise<string> {
  const res = await agent.get("/csrf-token");
  return (res.body as { csrfToken: string }).csrfToken;
}

describe.each(expressVersions)("csrf.bodyField (%s)", (_name, createApp) => {
  const build = (config: WebsecUserConfig = {}) =>
    makeApp(createApp, config, (a, sec) => {
      a.get("/csrf-token", sec.csrfRoute());
      a.post("/form", (req, res) => res.json({ body: req.body as unknown }));
    });

  it("accepts the token from the form field when enabled, and removes the field", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").type("form").send({ _csrf: token, name: "Ann" });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ body: { name: "Ann" } });
  });

  it("rejects a wrong token in the form field", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    await getToken(agent);
    const res = await agent.post("/form").type("form").send({ _csrf: "wrong", name: "Ann" });
    expect(res.status).toBe(403);
  });

  it("rejects another browser's token in the form field", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const alice = request.agent(app);
    const mallory = request.agent(app);
    await getToken(alice);
    const malloryToken = await getToken(mallory);
    const res = await alice.post("/form").type("form").send({ _csrf: malloryToken });
    expect(res.status).toBe(403);
  });

  it("ignores the form field when the option is off (the default)", async () => {
    const { app } = build();
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").type("form").send({ _csrf: token });
    expect(res.status).toBe(403);
  });

  it("reads the field only from form-encoded bodies, not JSON", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").send({ _csrf: token });
    expect(res.status).toBe(403);
  });

  it("does not read multipart bodies (they are not parsed before the check)", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").field("_csrf", token);
    expect(res.status).toBe(403);
  });

  it("prefers the header: a valid header passes even with a wrong field", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").type("form").set("x-csrf-token", token).send({ _csrf: "wrong" });
    expect(res.status).toBe(200);
  });

  it("with the default hpp guard, a repeated field keeps its LAST value, which must be valid", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const last = await agent.post("/form").type("form").send(`_csrf=wrong&_csrf=${token}`);
    expect(last.status).toBe(200);
    const first = await agent.post("/form").type("form").send(`_csrf=${token}&_csrf=wrong`);
    expect(first.status).toBe(403);
  });

  it("keeps a JSON field of the same name (only form bodies lose it)", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").set("x-csrf-token", token).send({ _csrf: "data" });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ body: { _csrf: "data" } });
  });

  it("refuses a field sent twice when hpp lets it through as an array", async () => {
    const { app } = build({ csrf: { bodyField: "_csrf" }, sanitize: { hpp: { whitelist: ["_csrf"] } } });
    const agent = request.agent(app);
    const token = await getToken(agent);
    const res = await agent.post("/form").type("form").send(`_csrf=${token}&_csrf=${token}`);
    expect(res.status).toBe(403);
  });
});

describe("csrf.bodyField config", () => {
  const check = (bodyField: unknown) => () =>
    resolveConfig({ csrf: { bodyField } } as WebsecUserConfig, { env: testEnv });
  it("is off by default", () => {
    expect(resolveConfig({}, { env: testEnv }).csrf.bodyField).toBeUndefined();
  });
  it.each(["_csrf", "csrf_token", "authenticity-token"])("accepts %s", (name) => {
    expect(check(name)).not.toThrow();
  });
  it.each(["", "a.b", "__proto__", "constructor", "has space", "x".repeat(65), 7])("refuses %j", (name) => {
    expect(check(name)).toThrow(/csrf\.bodyField/);
  });
});
