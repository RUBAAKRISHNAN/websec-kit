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
 */

/** @typedef {{ userId: number | null }} Session */

export const SESSION_COOKIE = "sid";

export function createSessions() {
  /** @type {Map<string, Session>} */
  const store = new Map();
  /** Sessions created during THIS request, before the browser has the cookie. */
  /** @type {WeakMap<object, string>} */
  const fresh = new WeakMap();

  /**
   * The current session id: one created during this request, or the
   * cookie's id if the store knows it. Unknown ids are ignored.
   * @param {import("node:http").IncomingMessage & { cookies?: unknown }} req
   * @returns {string | undefined}
   */
  function idOf(req) {
    const created = fresh.get(req);
    if (created !== undefined) return created;
    const cookies = /** @type {Record<string, unknown>} */ (req.cookies ?? {});
    const value = cookies[`__Host-${SESSION_COOKIE}`] ?? cookies[SESSION_COOKIE];
    return typeof value === "string" && store.has(value) ? value : undefined;
  }

  /**
   * @param {import("express").Request} req
   * @param {(name: string, value: string) => void} setCookie
   * @param {number | null} userId
   */
  function begin(req, setCookie, userId) {
    const id = randomBytes(32).toString("base64url");
    store.set(id, { userId });
    fresh.set(req, id);
    setCookie(SESSION_COOKIE, id);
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
     * @param {(name: string, value: string) => void} setCookie
     */
    ensure(req, setCookie) {
      if (idOf(req) === undefined) begin(req, setCookie, null);
    },
    /**
     * Logs a user in with a NEW session id; the old one stops working.
     * @param {import("express").Request} req
     * @param {(name: string, value: string) => void} setCookie
     * @param {number} userId
     */
    login(req, setCookie, userId) {
      const old = idOf(req);
      if (old !== undefined) store.delete(old);
      begin(req, setCookie, userId);
    },
  };
}
