import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

describe.each(APPS)("CORS (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: an evil origin is reflected with credentials"
      : "resists: no CORS headers for an unknown origin",
    async () => {
      const reply = await new Client(target).request("/search?q=apple", {
        headers: { origin: "https://evil.example" },
      });
      if (name === "vulnerable") {
        expect(reply.headers.get("access-control-allow-origin")).toBe("https://evil.example");
        expect(reply.headers.get("access-control-allow-credentials")).toBe("true");
      } else {
        expect(reply.headers.get("access-control-allow-origin")).toBeNull();
        expect(reply.headers.get("access-control-allow-credentials")).toBeNull();
      }
    },
  );
});
