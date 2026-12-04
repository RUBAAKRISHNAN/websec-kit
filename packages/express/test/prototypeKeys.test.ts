import express from "express";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import { blocked, expressVersions, makeApp } from "./helpers";

/*
 * Prototype-pollution keys. JSON.parse creates "__proto__" as an OWN
 * property (it does not set the prototype), so these payloads are sent as
 * raw JSON text: a JS object literal with __proto__ would not contain the key.
 */

const codeOf = (res: request.Response) => (res.body as { error?: { code?: string } }).error?.code;

describe.each(expressVersions)("prototype-pollution keys (%s)", (name, createApp) => {
  const build = (config = {}) =>
    makeApp(createApp, { csrf: { enabled: false }, ...config }, (a, sec) => {
      a.post("/echo", (req, res) => res.json({ keys: Object.keys(req.body as object) }));
      a.get("/echo", (req, res) => res.json({ keys: Object.keys(req.query) }));
      a.get("/items/:id", sec.guardParams(), (req, res) => res.json({ id: req.params["id"] }));
      a.get("/pair/:a/:b", sec.guardParams(), (req, res) => res.json(req.params));
      // A route that parses its own body: the global steps never see it.
      a.post(
        "/custom",
        express.text({ type: "*/*" }),
        (req, _res, next) => {
          req.body = JSON.parse(req.body as string) as unknown;
          next();
        },
        sec.guardBody(),
        (req, res) => res.json({ keys: Object.keys(req.body as object) }),
      );
    });
  const postJson = (app: ReturnType<typeof build>["app"], path: string, json: string) =>
    request(app).post(path).set("content-type", "application/json").send(json);

  afterEach(() => {
    // Whatever happened, the real prototype must be untouched.
    expect(Object.hasOwn(Object.prototype, "admin")).toBe(false);
  });

  it("the test payload really has __proto__ as an own key", () => {
    const parsed = JSON.parse('{"__proto__":{"admin":true}}') as object;
    expect(Object.hasOwn(parsed, "__proto__")).toBe(true);
  });

  it.each([
    ['{"__proto__":{"admin":true}}', "top level"],
    ['{"a":{"b":{"__proto__":{"admin":true}}}}', "nested"],
    ['{"list":[1,{"__proto__":{"admin":true}}]}', "inside an array"],
    ['{"constructor":{"prototype":{"admin":true}}}', "constructor.prototype"],
    ['{"x":[{"constructor":{"prototype":{"admin":true}}}]}', "constructor.prototype in an array"],
  ])("blocks %s (%s) with 400 PROTOTYPE_KEY_BLOCKED, logged", async (json) => {
    const { app, entries } = build();
    const res = await postJson(app, "/echo", json);
    expect(res.status).toBe(400);
    expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
    expect(blocked(entries)[0]?.reason).toBe("PROTOTYPE_KEY_BLOCKED");
  });

  it.each([
    '{"constructor[prototype][admin]":"1"}',
    '{"__proto__[admin]":"1"}',
    '{"a.__proto__.admin":"1"}',
    // Quoted bracket segments, as lodash-style path parsers read them.
    '{"a[\\"__proto__\\"][admin]":"1"}',
    "{\"a['constructor']['prototype'][admin]\":\"1\"}",
    // A path split across nesting levels.
    '{"a.constructor":{"prototype":{"admin":true}}}',
    '{"constructor":{"prototype.admin":true}}',
  ])("blocks the flat key path %s (even with NoSQL checks off)", async (json) => {
    const { app } = build({ sanitize: { noSqlKeys: { enabled: false } } });
    const res = await postJson(app, "/echo", json);
    expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
  });

  it("never lets __proto__ from a form body reach the route", async () => {
    const { app } = build();
    const res = await request(app).post("/echo").type("form").send("__proto__=1&name=x");
    // Express's form parser already drops it; if one ever kept it, it must be refused.
    if (res.status === 200) expect((res.body as { keys: string[] }).keys).toEqual(["name"]);
    else expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
  });

  it.each([
    '{"constructor":"Ada"}',
    '{"prototype":"x"}',
    '{"constructor":{"name":"x"}}',
    '{"name":"__proto__"}',
  ])("allows the legitimate %s", async (json) => {
    const { app } = build();
    expect((await postJson(app, "/echo", json)).status).toBe(200);
  });

  it.each([
    "/echo?__proto__=1",
    "/echo?constructor[prototype][admin]=1",
    "/echo?__proto__[admin]=1",
  ])("never lets %s reach the route", async (url) => {
    const { app } = build();
    const res = await request(app).get(url);
    if (name === "express 5") {
      // Node's simple query parser keeps these keys: they must be refused.
      expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
    } else if (res.status === 200) {
      // Express 4's qs drops prototype keys itself; the route sees none.
      const { keys } = res.body as { keys: string[] };
      expect(keys.some((k) => /__proto__|constructor/.test(k))).toBe(false);
    } else {
      expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
    }
  });

  it("guardParams refuses a __proto__ param and allows 'constructor'", async () => {
    const { app } = build();
    const res = await request(app).get("/items/__proto__");
    expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
    expect((await request(app).get("/items/constructor")).status).toBe(200);
  });

  it("guardParams refuses constructor + prototype split across two params", async () => {
    const { app } = build();
    const res = await request(app).get("/pair/constructor/prototype");
    expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
    expect((await request(app).get("/pair/prototype/constructor")).status).toBe(200);
  });

  it("guardBody checks bodies a route parses itself", async () => {
    const { app } = build();
    const res = await request(app)
      .post("/custom")
      .set("content-type", "text/plain")
      .send('{"a":[{"__proto__":{"admin":true}}]}');
    expect(codeOf(res)).toBe("PROTOTYPE_KEY_BLOCKED");
  });

  it("can be switched off (sanitize.prototypeKeys.enabled: false)", async () => {
    const { app } = build({ sanitize: { prototypeKeys: { enabled: false } } });
    expect((await postJson(app, "/echo", '{"__proto__":{"admin":true}}')).status).toBe(200);
  });
});
