import type { RateLimitStoreLike } from "@websec-kit/core";
import createDOMPurify from "dompurify";
import type { RequestHandler } from "express";
import request from "supertest";
import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";
import { isUnsafeFileName } from "../src/guardBody";
import { MAX_DEPTH } from "../src/sanitize";
import { expressVersions, makeApp } from "./helpers";

/*
 * Regression tests for the Phase 3 independent review: each one reproduces
 * a finding before its fix.
 */

/** Stands in for a custom parser that hands routes any value it likes. */
const setBody =
  (make: () => unknown): RequestHandler =>
  (req, _res, next) => {
    req.body = make();
    next();
  };
const setFiles =
  (files: unknown): RequestHandler =>
  (req, _res, next) => {
    Object.assign(req, { files });
    next();
  };

function nested(depth: number): unknown {
  let value: unknown = "leaf";
  for (let i = 0; i < depth; i++) value = { a: value };
  return value;
}

describe.each(expressVersions)("Phase 3 review fixes (%s)", (_name, createApp) => {
  it("is not widened by setConfig() or hooks on other DOMPurify instances", async () => {
    // Before the fix we used isomorphic-dompurify's ONE shared instance, so
    // any library calling its setConfig()/addHook() changed our sanitizer.
    // Here another library widens its own instance as far as it can...
    const shared = createDOMPurify(new JSDOM("").window);
    shared.setConfig({ ADD_ATTR: ["onerror"] });
    shared.addHook("uponSanitizeAttribute", (_node, data) => {
      data.forceKeepAttr = true;
    });
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a) => {
      a.post("/echo", (req, res) => res.json(req.body as unknown));
    });
    // ...and our sanitizer, using its own instance, is not affected.
    const res = await request(app)
      .post("/echo")
      .send({ comment: '<img src=x onerror="alert(1)">' });
    expect((res.body as { comment: string }).comment).not.toContain("onerror");
  });

  it("walks a cyclic or shared body once instead of looping forever", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a, sec) => {
      a.post(
        "/cyclic",
        setBody(() => {
          const shared = { html: "<b onclick=x>hi</b>" };
          const root: Record<string, unknown> = { one: shared, two: shared };
          root["self"] = root;
          return root;
        }),
        sec.guardBody(),
        (req, res) => {
          const body = req.body as { one: { html: string }; two: { html: string } };
          res.json({ one: body.one.html, same: body.one === body.two });
        },
      );
    });
    const res = await request(app).post("/cyclic");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ one: "<b>hi</b>", same: true });
  });

  it("rejects bodies nested deeper than it can check, in guardBody and the global stack", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a, sec) => {
      a.post(
        "/deep",
        setBody(() => nested(MAX_DEPTH + 5)),
        sec.guardBody(),
        (_req, res) => res.json({ ok: true }),
      );
      a.post("/json", (_req, res) => res.json({ ok: true }));
    });
    const deep = await request(app).post("/deep");
    expect(deep.status).toBe(400);
    expect((deep.body as { error: { code: string } }).error.code).toBe("BODY_REJECTED");

    const json = await request(app)
      .post("/json")
      .set("Content-Type", "application/json")
      .send(JSON.stringify(nested(MAX_DEPTH + 5)));
    expect(json.status).toBe(400);
    expect((json.body as { error: { code: string } }).error.code).toBe("BODY_REJECTED");

    const fine = await request(app)
      .post("/json")
      .set("Content-Type", "application/json")
      .send(JSON.stringify(nested(50)));
    expect(fine.status).toBe(200);
  });

  it("passes typed arrays and ArrayBuffers through untouched", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a, sec) => {
      a.post(
        "/u8",
        setBody(() => new Uint8Array([60, 98, 62])),
        sec.guardBody(),
        (req, res) => res.json({ kept: req.body instanceof Uint8Array }),
      );
      a.post(
        "/ab",
        setBody(() => new ArrayBuffer(4)),
        sec.guardBody(),
        (req, res) => res.json({ kept: req.body instanceof ArrayBuffer }),
      );
    });
    expect((await request(app).post("/u8")).body).toEqual({ kept: true });
    expect((await request(app).post("/ab")).body).toEqual({ kept: true });
  });

  it("checks file names in express-fileupload and formidable shapes too", async () => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a, sec) => {
      const ok: RequestHandler = (_req, res) => res.json({ ok: true });
      a.post("/single", setFiles({ avatar: { name: "..\\boot.ini" } }), sec.guardBody(), ok);
      a.post(
        "/formidable",
        setFiles({ doc: [{ originalFilename: "CON.txt" }] }),
        sec.guardBody(),
        ok,
      );
      a.post("/good", setFiles({ avatar: { name: "photo (1).png" } }), sec.guardBody(), ok);
    });
    expect((await request(app).post("/single")).status).toBe(400);
    expect((await request(app).post("/formidable")).status).toBe(400);
    expect((await request(app).post("/good")).status).toBe(200);
  });
});

describe("isUnsafeFileName", () => {
  it.each([
    "../etc/passwd",
    "a\\b.txt",
    "．．／etc", // fullwidth "../" (NFKC turns it into ASCII)
    "evil∕path",
    "invoice‮fdp.exe",
    "file.txt:hidden",
    "C:evil",
    "trailing.",
    "trailing ",
    "nul",
    "COM1.log",
    "lpt9",
    "a\u0085b",
    "a\u0000.png",
    "",
  ])("rejects %j", (name) => {
    expect(isUnsafeFileName(name)).toBe(true);
  });

  it.each(["photo.png", "résumé 2026.pdf", "日本語.txt", ".gitignore", "console.log", "a.b.c"])(
    "accepts %j",
    (name) => {
      expect(isUnsafeFileName(name)).toBe(false);
    },
  );
});

describe.each(expressVersions)("rate-limit store answers (%s)", (_name, createApp) => {
  const storeAnswering = (answer: unknown) => (): RateLimitStoreLike => ({
    increment: () => answer,
    decrement: () => undefined,
    resetKey: () => undefined,
  });

  it.each([
    ["NaN", { totalHits: Number.NaN }],
    ["null count", { totalHits: null }],
    ["missing count", {}],
    ["string count", { totalHits: "1" }],
    ["negative count", { totalHits: -1 }],
    ["null result", null],
  ])("treats %s as a store failure (auth limiter blocks)", async (_label, answer) => {
    const { app, entries } = makeApp(
      createApp,
      {
        csrf: { enabled: false },
        rateLimit: { store: storeAnswering(answer), global: { enabled: false } },
      },
      (a, sec) => {
        a.post("/login", sec.authLimiter(), (_req, res) => res.status(401).end());
      },
    );
    expect((await request(app).post("/login")).status).toBe(503);
    expect(entries.some((e) => String(e.msg).includes("rate-limit store failed"))).toBe(true);
  });

  it("logs a store whose init() rejects instead of crashing the process", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const { app, entries } = makeApp(createApp, {
        csrf: { enabled: false },
        rateLimit: {
          store: () => ({
            init: () => Promise.reject(new Error("cannot connect")),
            increment: () => ({ totalHits: 1 }),
            decrement: () => undefined,
            resetKey: () => undefined,
          }),
        },
      });
      await request(app).get("/");
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
      expect(entries.some((e) => String(e.msg).includes("rate-limit store failed"))).toBe(true);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});
