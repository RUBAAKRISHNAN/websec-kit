import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

/** A Node stack frame such as "at fn (C:\\srv\\app.js:10:5)" or "at /srv/app.js:10:5". */
const STACK_FRAME = /\n\s+at .+:\d+:\d+/;

describe.each(APPS)("information leakage (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: /boom returns the stack trace and X-Powered-By"
      : "resists: a generic error with security headers",
    async () => {
      const reply = await new Client(target).request("/boom");
      expect(reply.status).toBe(500);
      if (name === "vulnerable") {
        expect(reply.text).toMatch(STACK_FRAME);
        expect(reply.text).toContain("secret-config.json");
        expect(reply.headers.get("x-powered-by")).toBe("Express");
      } else {
        expect(reply.text).not.toMatch(STACK_FRAME);
        expect(reply.text).not.toContain("secret-config");
        expect(reply.headers.get("x-powered-by")).toBeNull();
        expect(reply.headers.get("content-security-policy")).not.toBeNull();
        expect(reply.headers.get("x-content-type-options")).toBe("nosniff");
      }
    },
  );

  it(
    name === "vulnerable"
      ? "is exploited: 404s carry X-Powered-By and no security headers"
      : "resists: 404s carry the security headers",
    async () => {
      const reply = await new Client(target).request("/no-such-page");
      expect(reply.status).toBe(404);
      if (name === "vulnerable") {
        // (Express 5's built-in 404 page does send its own tiny CSP and nosniff,
        // so the check is on what it still lacks.)
        expect(reply.headers.get("x-powered-by")).toBe("Express");
        expect(reply.headers.get("strict-transport-security")).toBeNull();
        expect(reply.headers.get("x-frame-options")).toBeNull();
      } else {
        expect(reply.headers.get("x-powered-by")).toBeNull();
        expect(reply.headers.get("content-security-policy")).not.toBeNull();
        expect(reply.headers.get("strict-transport-security")).not.toBeNull();
      }
    },
  );
});
