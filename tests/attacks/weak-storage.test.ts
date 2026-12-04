import { createHash } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

const PASSWORD = "carol-demo-pass-9";

describe.each(APPS)("password storage (%s app)", (name) => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp(name);
  });
  // (target is unset if starting the app failed; nothing to close then)
  afterAll(() => (target as Target | undefined)?.close());

  it(
    name === "vulnerable"
      ? "is exploited: the stored value is an unsalted SHA-1"
      : "resists: the stored value is an argon2id hash",
    async () => {
      const reply = await new Client(target).request("/signup", {
        json: { username: "carol", email: "carol@example.test", password: PASSWORD },
        csrf: true,
      });
      expect(reply.status).toBe(201);
      const row = target.db
        .prepare("SELECT password FROM users WHERE username = ?")
        .get("carol") as {
        password: string;
      };
      if (name === "vulnerable") {
        // Anyone with the database can look this up in a SHA-1 table.
        expect(row.password).toBe(createHash("sha1").update(PASSWORD).digest("hex"));
      } else {
        expect(row.password).toMatch(/^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$/);
        expect(row.password).not.toContain(PASSWORD);
      }
    },
  );
});
