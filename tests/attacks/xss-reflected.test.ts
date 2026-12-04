import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { executableContent } from "./dom";
import { APPS, Client, startApp, type Target } from "./harness";

const PAYLOAD = "<script>alert(1)</script>";

describe.each(APPS)("reflected XSS (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: the script is echoed into the page"
      : "resists: the name is shown as text",
    async () => {
      const page = await new Client(target).request(`/greet?name=${encodeURIComponent(PAYLOAD)}`);
      expect(page.status).toBe(200);
      if (name === "vulnerable") {
        expect(page.text).toContain(PAYLOAD);
        expect(executableContent(page.text)).toContain("<script>");
      } else {
        // Two layers: websec's input sanitizer strips the markup from the
        // query before the route runs, and the route escapes whatever is left.
        expect(executableContent(page.text)).toEqual([]);
        expect(page.text).not.toContain(PAYLOAD);
      }
    },
  );
});

describe("reflected XSS: the protected route's own escaping", () => {
  it("escapes characters that survive input sanitizing", async () => {
    // A name with no tags passes the input sanitizer unchanged, so this
    // checks the second layer (escapeHtml) on its own.
    const { escapeHtml } = await import("protected-app");
    expect(escapeHtml(`"a" & 'b' <c>`)).toBe("&#34;a&#34; &#38; &#39;b&#39; &#60;c&#62;");
    const target = await startApp("protected");
    try {
      const page = await new Client(target).request(
        `/greet?name=${encodeURIComponent('Tom "T" & Jerry')}`,
      );
      expect(page.text).toContain("Hello Tom &#34;T&#34; &#38; Jerry");
    } finally {
      await target.close();
    }
  });
});
