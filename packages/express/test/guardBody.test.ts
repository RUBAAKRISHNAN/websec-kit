import express, { type RequestHandler } from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { blocked, expressVersions, makeApp } from "./helpers";

/** Stands in for multer: puts file metadata on req.file / req.files (no real upload). */
const fakeMulter =
  (files: unknown, single?: unknown): RequestHandler =>
  (req, _res, next) => {
    Object.assign(req, { files, ...(single === undefined ? {} : { file: single }) });
    next();
  };

const file = (originalname: string, fieldname = "upload") => ({
  fieldname,
  originalname,
  mimetype: "image/png",
  size: 3,
});

describe.each(expressVersions)("guardBody (%s)", (_name, createApp) => {
  const build = (
    config = {},
    options?: Parameters<import("../src/index").WebsecStack["guardBody"]>[0],
  ) =>
    makeApp(createApp, { csrf: { enabled: false }, ...config }, (a, sec) => {
      const guard = sec.guardBody(options);
      a.post("/text", express.text(), guard, (req, res) => res.json({ body: req.body as unknown }));
      a.post("/vendor", express.json({ type: "application/vnd.app+json" }), guard, (req, res) =>
        res.json({ body: req.body as unknown }),
      );
      a.post("/raw", express.raw({ type: "application/octet-stream" }), guard, (req, res) =>
        res.json({ hex: Buffer.isBuffer(req.body) ? req.body.toString("hex") : null }),
      );
      a.post("/files", fakeMulter([file("cat.png")]), guard, (_req, res) => res.json({ ok: true }));
      a.post("/evil-name", fakeMulter([file("../../etc/passwd")]), guard, (_req, res) =>
        res.json({ ok: true }),
      );
      a.post("/nul-name", fakeMulter({ photos: [file("a.png\u0000.exe")] }), guard, (_req, res) =>
        res.json({ ok: true }),
      );
      a.post("/backslash", fakeMulter([], file("..\\win.ini")), guard, (_req, res) =>
        res.json({ ok: true }),
      );
      a.post("/field", fakeMulter([file("ok.png", "user[$ne]")]), guard, (_req, res) =>
        res.json({ ok: true }),
      );
    });

  const vendor = (app: import("express").Express, body: unknown) =>
    request(app)
      .post("/vendor")
      .set("Content-Type", "application/vnd.app+json")
      .send(JSON.stringify(body));

  it("sanitizes a text body from express.text()", async () => {
    const { app } = build();
    const res = await request(app)
      .post("/text")
      .set("Content-Type", "text/plain")
      .send("<img src=x onerror=alert(1)>hi");
    expect(res.body).toEqual({ body: '<img src="x">hi' });
  });

  it("blocks NoSQL keys in JSON from a custom parser, at any depth", async () => {
    const { app, entries } = build();
    const res = await vendor(app, { user: { profile: [{ name: { $gt: "" } }] } });
    expect(res.status).toBe(400);
    expect((res.body as { error: { code: string } }).error.code).toBe("NOSQL_KEY_BLOCKED");
    expect(blocked(entries).map((e) => e.reason)).toEqual(["NOSQL_KEY_BLOCKED"]);
  });

  it("sanitizes nested strings but never password or token fields", async () => {
    const { app } = build();
    const res = await vendor(app, {
      posts: [{ title: "<script>x</script>Hello", tags: ["<b onclick=1>a</b>"] }],
      password: "<b>keep</b>",
      apiToken: "<i>keep</i>",
    });
    expect(res.body).toEqual({
      body: {
        posts: [{ title: "Hello", tags: ["<b>a</b>"] }],
        password: "<b>keep</b>",
        apiToken: "<i>keep</i>",
      },
    });
  });

  it("leaves a Buffer body byte for byte and logs that it skipped it once", async () => {
    const { app, entries } = build();
    const bytes = Buffer.from([0x3c, 0x73, 0x00, 0xff, 0x24]);
    for (let i = 0; i < 2; i++) {
      const res = await request(app)
        .post("/raw")
        .set("Content-Type", "application/octet-stream")
        .send(bytes);
      expect(res.body).toEqual({ hex: bytes.toString("hex") });
    }
    expect(
      entries.filter((e) => String(e.msg).includes("guardBody skipped a binary body")),
    ).toHaveLength(1);
  });

  it("accepts normal multer-style file metadata", async () => {
    const { app } = build();
    expect((await request(app).post("/files")).status).toBe(200);
  });

  it.each(["/evil-name", "/nul-name", "/backslash"])(
    "rejects path tricks in file names (%s)",
    async (path) => {
      const { app, entries } = build();
      const res = await request(app).post(path);
      expect(res.status).toBe(400);
      expect((res.body as { error: { code: string } }).error.code).toBe("BODY_REJECTED");
      expect(blocked(entries)[0]?.reason).toBe("BODY_REJECTED");
    },
  );

  it("blocks NoSQL operators in file field names", async () => {
    const { app } = build();
    const res = await request(app).post("/field");
    expect((res.body as { error: { code: string } }).error.code).toBe("NOSQL_KEY_BLOCKED");
  });

  it("follows the config: nothing is checked when sanitize is off", async () => {
    const { app } = build({ sanitize: { enabled: false } });
    expect((await vendor(app, { a: { $gt: "" } })).status).toBe(200);
    const res = await request(app)
      .post("/text")
      .set("Content-Type", "text/plain")
      .send("<script>x</script>");
    expect(res.body).toEqual({ body: "<script>x</script>" });
  });

  it("lets a route turn single checks off", async () => {
    const { app } = build({}, { noSqlKeys: false, files: false });
    expect((await vendor(app, { a: { $gt: "" } })).status).toBe(200);
    expect((await request(app).post("/evil-name")).status).toBe(200);
    const html = await request(app)
      .post("/text")
      .set("Content-Type", "text/plain")
      .send("<script>x</script>ok");
    expect(html.body).toEqual({ body: "ok" });
  });

  it("cannot turn on a check the config turned off", async () => {
    const { app } = build({ sanitize: { html: { enabled: false } } }, { html: true });
    const res = await request(app).post("/text").set("Content-Type", "text/plain").send("<b>x</b>");
    expect(res.body).toEqual({ body: "<b>x</b>" });
  });

  it("is available as websec.guardBody() too", async () => {
    const { websec } = await import("../src/index");
    expect(typeof websec.guardBody()).toBe("function");
  });
});
