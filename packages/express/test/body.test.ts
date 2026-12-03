import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp } from "./helpers";

describe.each(expressVersions)("body limits (%s)", (_name, createApp) => {
  const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a) => {
    a.post("/echo", (req, res) => res.json({ size: JSON.stringify(req.body).length }));
  });

  it("returns 413 for an oversized JSON body", async () => {
    const res = await request(app)
      .post("/echo")
      .set("Content-Type", "application/json")
      .send(JSON.stringify({ data: "x".repeat(150 * 1024) }));
    expect(res.status).toBe(413);
    expect((res.body as { error: { code: string } }).error.code).toBe("PAYLOAD_TOO_LARGE");
  });

  it("returns 413 for an oversized form body", async () => {
    const res = await request(app)
      .post("/echo")
      .type("form")
      .send(`data=${"x".repeat(150 * 1024)}`);
    expect(res.status).toBe(413);
  });

  it("returns 400 for malformed JSON without echoing it", async () => {
    const res = await request(app)
      .post("/echo")
      .set("Content-Type", "application/json")
      .send('{"secret": "abc"');
    expect(res.status).toBe(400);
    expect(res.text).not.toContain("secret");
  });

  it("accepts a normal body", async () => {
    const res = await request(app).post("/echo").send({ a: 1 });
    expect(res.status).toBe(200);
  });
});
