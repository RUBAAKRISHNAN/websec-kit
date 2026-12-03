import request from "supertest";
import { describe, expect, it } from "vitest";
import { blocked, expressVersions, makeApp } from "./helpers";

describe.each(expressVersions)("input sanitizing (%s)", (_name, createApp) => {
  const build = (config = {}) =>
    makeApp(createApp, { csrf: { enabled: false }, ...config }, (a, sec) => {
      a.post("/echo", (req, res) => res.json({ body: req.body as unknown }));
      a.get("/echo", (req, res) => res.json({ query: req.query }));
      a.get("/items/:id", sec.guardParams(), (req, res) => res.json({ id: req.params["id"] }));
    });

  describe("NoSQL operator keys", () => {
    it.each([[{ username: { $gt: "" } }], [{ "user.name": "x" }], [{ list: [{ $where: "1" }] }]])(
      "blocks %j in the body",
      async (payload) => {
        const { app, entries } = build();
        const res = await request(app).post("/echo").send(payload);
        expect(res.status).toBe(400);
        expect((res.body as { error: { code: string } }).error.code).toBe("NOSQL_KEY_BLOCKED");
        expect(blocked(entries)[0]?.reason).toBe("NOSQL_KEY_BLOCKED");
      },
    );

    it.each(["/echo?user[$ne]=x", "/echo?$where=1", "/echo?a.b=1"])("blocks %s", async (url) => {
      const { app } = build();
      expect((await request(app).get(url)).status).toBe(400);
    });

    it("blocks operator-looking params on routes using guardParams", async () => {
      const { app } = build();
      expect((await request(app).get("/items/$gt")).status).toBe(400);
      expect((await request(app).get("/items/42")).status).toBe(200);
    });

    it("allows ordinary keys and values with dollar signs or dots inside values", async () => {
      const { app } = build();
      const res = await request(app).post("/echo").send({ price: "$5.00", email: "a.b@c.example" });
      expect(res.status).toBe(200);
    });
  });

  describe("HTML", () => {
    it("removes script tags, event handlers and javascript: URLs", async () => {
      const { app } = build();
      const res = await request(app)
        .post("/echo")
        .send({
          comment: "<script>alert(1)</script>hello",
          image: '<img src="x" onerror="alert(1)">',
          link: "javascript:alert(1)",
          spaced: "  JaVaScRiPt:alert(1)",
          nested: { deep: ["<svg onload=alert(1)>"] },
        });
      const body = (res.body as { body: Record<string, unknown> }).body;
      expect(body["comment"]).toBe("hello");
      expect(body["image"]).toBe('<img src="x">');
      expect(body["link"]).toBe("");
      expect(body["spaced"]).toBe("");
      expect(JSON.stringify(body["nested"])).not.toContain("onload");
    });

    it("leaves plain text untouched", async () => {
      const { app } = build();
      const text = 'Tom & Jerry say 2 < 3 and "hi"';
      const res = await request(app).post("/echo").send({ text });
      expect((res.body as { body: { text: string } }).body.text).toBe(text);
    });

    it("sanitizes query strings too", async () => {
      const { app } = build();
      const res = await request(app).get("/echo").query({ q: "<script>x</script>ok" });
      expect((res.body as { query: { q: string } }).query.q).toBe("ok");
    });

    it("can be turned off", async () => {
      const { app } = build({ sanitize: { html: { enabled: false } } });
      const res = await request(app).post("/echo").send({ c: "<b>x</b>" });
      expect((res.body as { body: { c: string } }).body.c).toBe("<b>x</b>");
    });
  });

  describe("parameter pollution (hpp)", () => {
    it("keeps only the last value of a duplicated parameter", async () => {
      const { app } = build();
      const res = await request(app).get("/echo?role=user&role=admin");
      expect((res.body as { query: { role: unknown } }).query.role).toBe("admin");
    });

    it("keeps arrays for whitelisted parameters", async () => {
      const { app } = build({ sanitize: { hpp: { whitelist: ["tag"] } } });
      const res = await request(app).get("/echo?tag=a&tag=b");
      expect((res.body as { query: { tag: unknown } }).query.tag).toEqual(["a", "b"]);
    });
  });
});
