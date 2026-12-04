import { randomBytes } from "node:crypto";

/*
 * A minimal server-side session store for the demo (in memory; use a real
 * store such as Redis in production).
 *
 * - The cookie holds only a random 32-byte id: it says nothing about the
 *   user, so it can't be guessed or edited into someone else's session.
 * - Every visitor gets an anonymous session first, so CSRF tokens can be
 *   bound to it even on the login form.
 * - Logging in replaces the session id (stops session fixation).
 * - Only the cookie name websec actually set is read (`__Host-sid` in strict
 *   mode), so a plain `sid` planted by a sibling subdomain is ignored.
 * - Sessions end on the server after `ttlMs` without use (a stolen id stops
 *   working), and at most `maxSessions` are kept (least recently used go first).
 */

/** @typedef {{ userId: number | null, expiresAt: number }} Session */

export const SESSION_COOKIE = "sid";

/**
 * @param {{ ttlMs?: number, maxSessions?: number, now?: () => number }} [options]
 *   ttlMs: idle timeout (default 2 hours, like websec's cookie maxAge);
 *   maxSessions: memory cap (default 10 000); now: clock, for tests.
 */
export function createSessions(options = {}) {
  const { ttlMs = 2 * 60 * 60 * 1000, maxSessions = 10_000, now = Date.now } = options;
  /** Insertion order = least recently used first. @type {Map<string, Session>} */
  const store = new Map();
  /** Sessions created during THIS request, before the browser has the cookie. */
  /** @type {WeakMap<object, string>} */
  const fresh = new WeakMap();
  /** The final cookie name websec's secureCookie() used (learned on first set). */
  /** @type {string | undefined} */
  let cookieName;

  /**
   * Returns a live session and marks it as just used; drops an expired one.
   * @param {string} id
   */
  function touch(id) {
    const session = store.get(id);
    if (session === undefined) return undefined;
    store.delete(id);
    if (session.expiresAt <= now()) return undefined;
    session.expiresAt = now() + ttlMs;
    store.set(id, session); // move to the most-recent end
    return session;
  }

  /**
   * The current session id: one created during this request, or the
   * cookie's id if the store knows it and it hasn't expired. Unknown ids
   * are ignored.
   * @param {import("node:http").IncomingMessage & { cookies?: unknown }} req
   * @returns {string | undefined}
   */
  function idOf(req) {
    const created = fresh.get(req);
    if (created !== undefined) return created;
    if (cookieName === undefined) return undefined; // no session was ever issued
    const cookies = /** @type {Record<string, unknown>} */ (req.cookies ?? {});
    const value = cookies[cookieName];
    return typeof value === "string" && touch(value) !== undefined ? value : undefined;
  }

  /**
   * @param {import("express").Request} req
   * @param {(name: string, value: string) => string} setCookie returns the final cookie name
   * @param {number | null} userId
   */
  function begin(req, setCookie, userId) {
    const id = randomBytes(32).toString("base64url");
    store.set(id, { userId, expiresAt: now() + ttlMs });
    while (store.size > maxSessions) {
      const oldest = store.keys().next().value;
      if (oldest === undefined) break;
      store.delete(oldest);
    }
    fresh.set(req, id);
    cookieName = setCookie(SESSION_COOKIE, id);
    return id;
  }

  return {
    idOf,
    /** @param {import("express").Request} req */
    get: (req) => {
      const id = idOf(req);
      return id === undefined ? undefined : store.get(id);
    },
    /**
     * Makes sure the visitor has a session (anonymous until login).
     * @param {import("express").Request} req
     * @param {(name: string, value: string) => string} setCookie
     */
    ensure(req, setCookie) {
      if (idOf(req) === undefined) begin(req, setCookie, null);
    },
    /**
     * Logs a user in with a NEW session id; the old one stops working.
     * @param {import("express").Request} req
     * @param {(name: string, value: string) => string} setCookie
     * @param {number} userId
     */
    login(req, setCookie, userId) {
      const old = idOf(req);
      if (old !== undefined) store.delete(old);
      begin(req, setCookie, userId);
    },
  };
}
