import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

describe.each(APPS)("NoSQL operator injection (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? 'is exploited: {"$ne": null} logs in as alice'
      : "resists: the operator is blocked and logged",
    async () => {
      const reply = await new Client(target).request("/login-nosql", {
        json: { username: "alice", password: { $ne: null } },
        csrf: true,
      });
      if (name === "vulnerable") {
        expect(reply.status).toBe(200);
        expect((reply.json() as { username: string }).username).toBe("alice");
      } else {
        expect(reply.status).toBe(400);
        expect((reply.json() as { error: { code: string } }).error.code).toBe("NOSQL_KEY_BLOCKED");
        expect(target.logs.some((e) => e.reason === "NOSQL_KEY_BLOCKED")).toBe(true);
      }
    },
  );

  it("still logs in with the right password", async () => {
    const reply = await new Client(target).request("/login-nosql", {
      json: { username: "bob", password: "bob-demo-pass" },
      csrf: true,
    });
    expect(reply.status).toBe(200);
  });
});
