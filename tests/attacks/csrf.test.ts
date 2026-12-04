import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

const emailOf = (target: Target, id: number) =>
  (target.db.prepare("SELECT email FROM users WHERE id = ?").get(id) as { email: string }).email;

describe.each(APPS)("CSRF (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: a forged cross-site form changes the email"
      : "resists: the forged form gets 403, the email is unchanged",
    async () => {
      const victim = new Client(target);
      expect((await victim.login("alice")).status).toBe(200);
      const before = emailOf(target, 1);
      // The attacker's page submits a form to our app. The browser attaches the
      // victim's cookies, but the attacker can't read or send our CSRF token.
      const forged = await victim.request("/profile/email", {
        form: { email: "attacker@evil.example" },
        headers: { origin: "https://evil.example", referer: "https://evil.example/prize" },
      });
      if (name === "vulnerable") {
        expect(forged.status).toBe(200);
        expect(emailOf(target, 1)).toBe("attacker@evil.example");
      } else {
        expect(forged.status).toBe(403);
        expect(emailOf(target, 1)).toBe(before);
      }
    },
  );

  it("lets the real page change the email (with a valid token where needed)", async () => {
    const user = new Client(target);
    await user.login("bob");
    const reply = await user.request("/profile/email", {
      json: { email: "bob.new@example.test" },
      csrf: true,
    });
    expect(reply.status).toBe(200);
    expect(emailOf(target, 2)).toBe("bob.new@example.test");
  });
});
