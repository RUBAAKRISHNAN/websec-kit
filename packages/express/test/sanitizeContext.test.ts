import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp } from "./helpers";

/*
 * NodeGoat trial, item 17: what the input sanitizer does and does NOT do.
 * Verdict: no bypass. Markup is cleaned; plain text that only becomes
 * dangerous inside an HTML attribute is a context problem the app's output
 * escaping must solve. These tests pin both sides so the docs stay true.
 */
describe.each(expressVersions)("sanitizer: markup vs context (%s)", (_name, createApp) => {
  const echo = async (value: string) => {
    const { app } = makeApp(createApp, { csrf: { enabled: false } }, (a) => {
      a.post("/echo", (req, res) => res.json(req.body));
    });
    const res = await request(app).post("/echo").send({ value });
    return (res.body as { value: string }).value;
  };

  it("removes event handlers and script from markup", async () => {
    expect(await echo("<img src=x onerror=alert(1)>")).toBe('<img src="x">');
    expect(await echo("<svg onload=alert(1)></svg>")).not.toMatch(/onload/);
    expect(await echo("<b>hi</b><script>alert(1)</script>")).toBe("<b>hi</b>");
    expect(await echo('<a href="javascript:alert(1)">x</a>')).not.toMatch(/javascript:/);
  });

  it("leaves attribute-breakout TEXT unchanged: only output escaping helps there", async () => {
    // No tag, so nothing to sanitize. Unsafe only if the app writes it
    // unescaped inside an attribute value, e.g. value="{{name}}".
    const text = '" autofocus onfocus="alert(1)';
    expect(await echo(text)).toBe(text);
  });

  it("keeps <form> and <input> (DOMPurify default); CSP form-action is the backstop", async () => {
    expect(await echo('<form action="https://evil.example"><input name="pw"></form>')).toBe(
      '<form action="https://evil.example"><input name="pw"></form>',
    );
  });
});
