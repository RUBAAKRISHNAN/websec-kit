import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

describe.each(APPS)("IDOR on /notes/:id (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: alice reads bob's private note"
      : "resists: 403 for someone else's note",
    async () => {
      const alice = new Client(target);
      expect((await alice.login("alice")).status).toBe(200);
      const reply = await alice.request("/notes/2"); // note 2 belongs to bob
      if (name === "vulnerable") {
        expect(reply.status).toBe(200);
        expect(reply.text).toContain("Bob's private diary entry");
      } else {
        expect(reply.status).toBe(403);
        expect(reply.text).not.toContain("diary");
      }
    },
  );

  it("lets alice read her own note", async () => {
    const alice = new Client(target);
    await alice.login("alice");
    const reply = await alice.request("/notes/1");
    expect(reply.status).toBe(200);
    expect(reply.text).toContain("Alice's private shopping list");
  });
});
