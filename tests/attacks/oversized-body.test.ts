import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

describe.each(APPS)("oversized body (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: a 200 kB comment is accepted"
      : "resists: 413 over the 100 kB limit",
    async () => {
      const reply = await new Client(target).request("/comments", {
        json: { author: "mallory", body: "A".repeat(200 * 1024) },
        csrf: true,
      });
      expect(reply.status).toBe(name === "vulnerable" ? 201 : 413);
    },
  );
});
