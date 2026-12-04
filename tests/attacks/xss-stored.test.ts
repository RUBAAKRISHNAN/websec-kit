import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { executableContent } from "./dom";
import { APPS, Client, startApp, type Target } from "./harness";

// A textbook stored-XSS payload: a script tag, an event handler and a javascript: link.
const PAYLOAD =
  '<script>alert(1)</script><img src=x onerror="alert(1)"><a href="javascript:alert(1)">click</a>';

describe.each(APPS)("stored XSS (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: the script is stored and served"
      : "resists: nothing executable is served",
    async () => {
      const client = new Client(target);
      const posted = await client.request("/comments", {
        json: { author: "mallory", body: PAYLOAD },
        csrf: true,
      });
      expect(posted.status).toBe(201);
      const page = await new Client(target).request("/comments");
      expect(page.status).toBe(200);
      if (name === "vulnerable") {
        expect(page.text).toContain("<script>alert(1)</script>");
        expect(executableContent(page.text)).toEqual(
          expect.arrayContaining(["<script>", "onerror=", "href=javascript:"]),
        );
      } else {
        expect(executableContent(page.text)).toEqual([]);
        expect(page.text).toContain("mallory"); // the comment itself is still shown
      }
    },
  );
});
