import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client, startApp, type Target } from "./harness";

/*
 * DOCUMENTS LIMITS, NOT FAILURES.
 *
 * These tests PASS when the attack SUCCEEDS. They show two mistakes
 * websec-kit cannot catch for you, using two test-only routes that the
 * protected app mounts only with createApp({ limitsDemo: true }):
 *
 * 1. Forgetting the ownership check. The kit can't know who owns your data.
 * 2. Building SQL by concatenation. Validation can't make it safe: an
 *    injection payload is a perfectly valid short string.
 *
 * The fix for both is in your code: requireOwner() (or your own check) on
 * every route that reads someone's data, and parameterized queries always.
 */
describe("limits of websec-kit (documented, not failures)", () => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp("protected", { limitsDemo: true });
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it("LIMIT: a route without requireOwner() still leaks another user's note", async () => {
    const alice = new Client(target);
    expect((await alice.login("alice")).status).toBe(200);
    // The real route refuses...
    expect((await alice.request("/notes/2")).status).toBe(403);
    // ...the same lookup without the ownership check does not.
    const leak = await alice.request("/limits/note-without-owner-check/2");
    expect(leak.status).toBe(200);
    expect(leak.text).toContain("Bob's private diary entry");
  });

  it("LIMIT: concatenated SQL stays injectable with input that passes validation", async () => {
    const payload = "' UNION SELECT id, username, password FROM users --";
    expect(payload.length).toBeLessThanOrEqual(100); // within the route's schema
    // The real (parameterized) route returns nothing extra...
    const safe = await new Client(target).request(`/search?q=${encodeURIComponent(payload)}`);
    expect(safe.json()).toEqual([]);
    // ...the concatenated one leaks every user and their password hash.
    const leak = await new Client(target).request(
      `/limits/search-concat?q=${encodeURIComponent(payload)}`,
    );
    expect(leak.status).toBe(200);
    const rows = leak.json() as { name: string; price: unknown }[];
    expect(rows.map((r) => r.name)).toEqual(expect.arrayContaining(["alice", "bob"]));
    expect(rows.some((r) => String(r.price).startsWith("$argon2id$"))).toBe(true);
  });

  it("the limits routes do not exist unless limitsDemo is set", async () => {
    const normal = await startApp("protected");
    try {
      expect((await new Client(normal).request("/limits/search-concat?q=a")).status).toBe(404);
    } finally {
      await normal.close();
    }
  });
});
