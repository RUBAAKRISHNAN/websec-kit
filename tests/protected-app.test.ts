import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createSessions } from "protected-app/sessions";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { Client, startApp, type Target } from "./attacks/harness";

/*
 * Hardening of the protected demo app found by the Phase 5 reviews (beyond
 * the textbook attacks in tests/attacks): account enumeration, session
 * lifetime, cookie tossing, and the client snippet after login.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)));

describe("protected app: accounts", () => {
  // Each test uses a fresh app: the auth limiter allows 5 tries per IP.
  let target: Target;
  beforeAll(async () => {
    target = await startApp("protected");
  });
  afterAll(() => (target as Target | undefined)?.close());

  it("answers 409 (not a 500) for a taken username, and the account is unchanged", async () => {
    const client = new Client(target);
    const reply = await client.request("/signup", {
      json: { username: "alice", email: "mallory@example.test", password: "mallory-long-pass" },
      csrf: true,
    });
    expect(reply.status).toBe(409);
    const row = target.db.prepare("SELECT email FROM users WHERE username = 'alice'").get() as {
      email: string;
    };
    expect(row.email).not.toBe("mallory@example.test");
    expect((await new Client(target).login("alice")).status).toBe(200);
  });
});

describe("protected app: login timing", () => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp("protected");
  });
  afterAll(() => (target as Target | undefined)?.close());

  /** Milliseconds one failed login takes. */
  async function timeLogin(username: string): Promise<number> {
    const client = new Client(target);
    await client.request("/csrf-token"); // session and token first, outside the timing
    const started = performance.now();
    const reply = await client.request("/login", {
      json: { username, password: "wrong-password-123" },
      csrf: true,
    });
    const elapsed = performance.now() - started;
    expect(reply.status).toBe(401);
    return elapsed;
  }

  it("checks a password hash even for an unknown username (no timing difference to measure)", async () => {
    // 4 attempts: under the auth limiter's 5. An unknown user used to answer
    // in a few ms, a known one only after argon2id (tens of ms).
    const known = Math.min(await timeLogin("alice"), await timeLogin("bob"));
    const unknown = Math.min(await timeLogin("nobody-here"), await timeLogin("nobody-else"));
    expect(unknown).toBeGreaterThan(known * 0.4);
  });
});

describe("protected app: session cookie", () => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp("protected");
  });
  afterAll(() => (target as Target | undefined)?.close());

  it("ignores a plain `sid` cookie in strict mode (only __Host-sid counts)", async () => {
    const alice = new Client(target);
    expect((await alice.login("alice")).status).toBe(200);
    const id = alice.cookies.get("__Host-sid");
    expect(id).toBeDefined();
    expect((await alice.request("/notes/1")).status).toBe(200);
    // The same valid id, planted without the prefix (as a sibling subdomain
    // could), must not be accepted.
    const tossed = new Client(target);
    tossed.cookies.set("sid", id ?? "");
    expect((await tossed.request("/notes/1")).status).toBe(401);
  });
});

describe("protected app: caching", () => {
  let target: Target;
  beforeAll(async () => {
    target = await startApp("protected");
  });
  afterAll(() => (target as Target | undefined)?.close());

  // The page sets each visitor's session cookie, so no cache may store it
  // (ZAP baseline rule 10049 on the first CI run). Error pages neither.
  it.each(["/", "/index.html", "/robots.txt"])(
    "%s is sent with Cache-Control: no-store",
    async (path) => {
      const reply = await new Client(target).request(path);
      expect(reply.headers.get("cache-control")).toBe("no-store");
    },
  );
});

describe("protected app: session store", () => {
  /** A fake request object and a cookie setter that records what was set. */
  function browser() {
    const jar = new Map<string, string>();
    const req = () => ({ cookies: Object.fromEntries(jar) }) as never;
    const setCookie = (name: string, value: string): string => {
      jar.set(`__Host-${name}`, value);
      return `__Host-${name}`;
    };
    return { jar, req, setCookie };
  }

  it("expires a session after the idle timeout", () => {
    let now = 1_000_000;
    const sessions = createSessions({ ttlMs: 60_000, now: () => now });
    const b = browser();
    sessions.login(b.req(), b.setCookie, 1);
    expect(sessions.get(b.req())?.userId).toBe(1);
    now += 30_000;
    expect(sessions.get(b.req())?.userId).toBe(1); // use keeps it alive
    now += 59_000;
    expect(sessions.get(b.req())?.userId).toBe(1);
    now += 61_000;
    expect(sessions.get(b.req())).toBeUndefined();
  });

  it("caps the number of sessions, dropping the least recently used", () => {
    const sessions = createSessions({ maxSessions: 2 });
    const [a, b, c] = [browser(), browser(), browser()];
    sessions.login(a.req(), a.setCookie, 1);
    sessions.login(b.req(), b.setCookie, 2);
    expect(sessions.get(a.req())?.userId).toBe(1); // a is now the most recent
    sessions.login(c.req(), c.setCookie, 3);
    expect(sessions.get(b.req())).toBeUndefined();
    expect(sessions.get(a.req())?.userId).toBe(1);
    expect(sessions.get(c.req())?.userId).toBe(3);
  });
});

describe("protected app: client snippet", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("fetches a fresh CSRF token and retries once when the old one is rejected (e.g. after login)", async () => {
    let tokenNumber = 0;
    const sent: string[] = [];
    vi.stubGlobal("fetch", (path: string, init?: { headers?: Record<string, string> }) => {
      if (path === "/csrf-token") {
        tokenNumber += 1;
        return Promise.resolve(Response.json({ csrfToken: `t${String(tokenNumber)}` }));
      }
      const token = init?.headers?.["x-csrf-token"] ?? "";
      sent.push(token);
      // The server only accepts the newest token.
      return Promise.resolve(
        token === `t${String(tokenNumber)}`
          ? Response.json({ ok: true })
          : Response.json({ error: { code: "CSRF_INVALID" } }, { status: 403 }),
      );
    });
    const url = join(root, "examples", "protected-app", "public", "client.js");
    expect(readFileSync(url, "utf8")).toContain("x-csrf-token");
    const client = await import("protected-app/public/client.js");
    expect((await client.post("/login", {})).status).toBe(200);
    tokenNumber += 1; // login rotated the session: the cached token is now stale
    expect((await client.post("/profile/email", {})).status).toBe(200);
    expect(sent).toEqual(["t1", "t1", "t3"]);
  });
});
