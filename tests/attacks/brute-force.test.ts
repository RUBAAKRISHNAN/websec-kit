import { afterEach, describe, expect, it } from "vitest";
import { APPS, Client, startApp, type Target } from "./harness";

const ATTEMPTS = 20;

describe.each(APPS)("password brute force (%s app)", (name) => {
  let target: Target | undefined;
  afterEach(async () => {
    await target?.close();
  });

  /** 20 wrong passwords for alice; a real attacker fetches a valid CSRF token each time. */
  async function guess(spoofIp: boolean): Promise<number[]> {
    target = await startApp(name);
    const client = new Client(target);
    const statuses: number[] = [];
    for (let i = 0; i < ATTEMPTS; i++) {
      const reply = await client.request("/login", {
        json: { username: "alice", password: `guess-number-${String(i)}` },
        csrf: true,
        headers: spoofIp ? { "x-forwarded-for": `203.0.113.${String(i + 1)}` } : {},
      });
      statuses.push(reply.status);
      if (name === "protected" && i === 5) {
        // The standard (draft-8) rate-limit headers tell clients when to retry.
        expect(reply.headers.get("ratelimit")).toMatch(/r=0/);
        expect(reply.headers.get("ratelimit-policy")).toMatch(/q=5/);
      }
    }
    return statuses;
  }

  it(
    name === "vulnerable"
      ? "is exploited: all 20 guesses are processed"
      : "resists: 429 from the 6th attempt",
    async () => {
      const statuses = await guess(false);
      if (name === "vulnerable") {
        expect(statuses).toEqual(Array<number>(ATTEMPTS).fill(401));
      } else {
        expect(statuses.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
        expect(statuses.slice(5)).toEqual(Array<number>(ATTEMPTS - 5).fill(429));
      }
    },
  );

  it(
    name === "vulnerable"
      ? "has no limit for a spoofed X-Forwarded-For to reset either"
      : "resists: a spoofed X-Forwarded-For does not reset the limit",
    async () => {
      const statuses = await guess(true);
      if (name === "vulnerable") expect(statuses).not.toContain(429);
      else expect(statuses.slice(5)).toEqual(Array<number>(ATTEMPTS - 5).fill(429));
    },
  );
});
