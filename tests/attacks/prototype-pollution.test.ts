import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

// The attack: a JSON body with an own "__proto__" key (JSON.parse creates it
// as an ordinary key), sent to a route that deep-merges the body into an
// object. The naive merge then writes into the object's prototype, which
// every user's preferences inherit from.
const PAYLOAD = '{"theme":"dark","__proto__":{"isAdmin":true}}';

describe.each(APPS)("Prototype pollution (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());
  // The demo pollutes only its own private defaults object, never the
  // test process's Object.prototype; this proves it.
  afterEach(() => {
    expect(Object.prototype.hasOwnProperty.call(Object.prototype, "isAdmin")).toBe(false);
  });

  it(
    name === "vulnerable"
      ? "is exploited: every fresh preferences object becomes an admin"
      : "resists: the key is refused with 400 and logged",
    async () => {
      // Sanity check: the payload really carries "__proto__" as an own key.
      expect(Object.keys(JSON.parse(PAYLOAD) as object)).toContain("__proto__");
      const client = new Client(target);
      const reply = await client.request("/preferences", {
        rawJson: PAYLOAD,
        csrf: true,
      });
      const fresh = await client.request("/preferences/fresh");
      const isAdmin = (fresh.json() as { isAdmin: boolean }).isAdmin;
      if (name === "vulnerable") {
        expect(reply.status).toBe(200);
        expect(isAdmin).toBe(true);
      } else {
        expect(reply.status).toBe(400);
        expect((reply.json() as { error: { code: string } }).error.code).toBe(
          "PROTOTYPE_KEY_BLOCKED",
        );
        expect(target.logs.some((e) => e.reason === "PROTOTYPE_KEY_BLOCKED")).toBe(true);
        expect(isAdmin).toBe(false);
      }
    },
  );

  it("still accepts ordinary preferences", async () => {
    const reply = await new Client(target).request("/preferences", {
      json: { theme: "dark" },
      csrf: true,
    });
    expect(reply.status).toBe(200);
    expect((reply.json() as { theme: string }).theme).toBe("dark");
  });
});
