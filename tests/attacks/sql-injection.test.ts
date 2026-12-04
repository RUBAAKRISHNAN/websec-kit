import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

describe.each(APPS)("SQL injection (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());
  const exploited = name === "vulnerable";

  it(
    exploited
      ? "is exploited: an always-true username logs in without the password"
      : "resists: the always-true login fails",
    async () => {
      const client = new Client(target);
      const reply = await client.request("/login", {
        json: { username: "' OR '1'='1' --", password: "not-the-password" },
        csrf: true,
      });
      if (exploited) {
        expect(reply.status).toBe(200);
        expect((reply.json() as { username: string }).username).toBe("alice");
        expect(client.cookies.has("session")).toBe(true);
      } else {
        expect([400, 401]).toContain(reply.status);
        expect(reply.text).not.toContain("alice");
      }
    },
  );

  it(
    exploited
      ? "is exploited: UNION SELECT on /search leaks the users table"
      : "resists: UNION SELECT returns no extra rows",
    async () => {
      const q = "' UNION SELECT id, username, password FROM users --";
      const reply = await new Client(target).request(`/search?q=${encodeURIComponent(q)}`);
      if (exploited) {
        expect(reply.status).toBe(200);
        const names = (reply.json() as { name: string }[]).map((r) => r.name);
        expect(names).toEqual(expect.arrayContaining(["alice", "bob"]));
      } else {
        expect(reply.text).not.toContain("alice");
        expect(reply.text).not.toContain("bob");
        if (reply.status === 200) expect(reply.json() as unknown[]).toEqual([]);
      }
    },
  );

  it("still finds normal products (the route works on both)", async () => {
    const reply = await new Client(target).request("/search?q=apple");
    expect(reply.status).toBe(200);
    expect((reply.json() as { name: string }[]).map((r) => r.name)).toEqual([
      "Red apple",
      "Green apple",
    ]);
  });
});
