// INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.
//
// Every route below contains a deliberate, textbook security flaw so that
// websec-kit's attack tests can prove they really detect it. Each flaw is
// marked "FLAW (OWASP Axx)". examples/protected-app has the same routes,
// written safely with websec-kit.

import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import express from "express";
import { SEED_USERS, naiveMerge, seed } from "websec-demo-shared";

/**
 * FLAW (A02 Cryptographic Failures): an unsalted, fast hash. Identical
 * passwords get identical hashes, and SHA-1 of common passwords is in every
 * lookup table, so this is "reversible" in practice.
 * @param {string} password
 */
export const weakHash = (password) => createHash("sha1").update(password).digest("hex");

/** @param {string} text */
const raw = (text) => text; // FLAW (A03 XSS): no escaping at all. Named so it's obvious.

/**
 * Reads cookies by hand (no signing, no validation).
 * @param {string | undefined} header
 */
function parseCookies(header) {
  /** @type {Record<string, string>} */
  const cookies = {};
  for (const part of (header ?? "").split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name) cookies[name] = decodeURIComponent(rest.join("="));
  }
  return cookies;
}

/**
 * A tiny stand-in for a MongoDB-style `find()` that understands $ne, $gt
 * and $regex, the operators an attacker uses for operator injection.
 * @param {Record<string, unknown>} doc
 * @param {Record<string, unknown>} query
 */
function matches(doc, query) {
  return Object.entries(query).every(([field, condition]) => {
    const value = doc[field];
    if (condition !== null && typeof condition === "object") {
      const ops = /** @type {Record<string, unknown>} */ (condition);
      if ("$ne" in ops && value === ops["$ne"]) return false;
      if ("$gt" in ops && !(String(value) > String(ops["$gt"]))) return false;
      if ("$regex" in ops && !new RegExp(String(ops["$regex"])).test(String(value))) return false;
      return true;
    }
    return value === condition;
  });
}

/**
 * Safety guard: throws if either the given env or the real process
 * environment says production. Checked by createApp() (which is exported, so
 * someone could listen() on it themselves) and again by start().
 * @param {Record<string, string | undefined>} [env]
 */
export function refuseProduction(env = process.env) {
  if (env["NODE_ENV"] === "production" || process.env["NODE_ENV"] === "production") {
    throw new Error(
      "vulnerable-app refuses to start with NODE_ENV=production: it is INTENTIONALLY INSECURE and must never be deployed.",
    );
  }
}

/**
 * Builds the vulnerable app with a fresh in-memory database.
 * Refuses NODE_ENV=production. Prefer start(), which also binds to
 * 127.0.0.1 only.
 * @returns {Promise<{ app: import("express").Express, db: DatabaseSync }>}
 */
export async function createApp() {
  refuseProduction();
  const db = new DatabaseSync(":memory:");
  await seed(db, weakHash);
  // A "document store" next to SQL for the NoSQL route. FLAW (A02): it
  // keeps the demo passwords in plain text.
  /** @type {Record<string, unknown>[]} */
  const userDocs = SEED_USERS.map((u) => ({
    id: u.id,
    username: u.username,
    password: u.password,
  }));

  const app = express();
  // FLAW (A05 Security Misconfiguration): Express's X-Powered-By header is
  // left on and no security headers (CSP, HSTS, nosniff, framing) are sent.

  // FLAW (A05): CORS reflects ANY Origin and allows credentials, so every
  // website can read logged-in users' responses.
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin !== undefined) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
    }
    next();
  });

  // FLAW (A05): a 10 MB body limit, so huge payloads are read into memory.
  app.use(express.json({ limit: "10mb" }));
  app.use(express.urlencoded({ extended: true, limit: "10mb" }));

  /**
   * FLAW (A07 Identification and Authentication Failures): the session
   * cookie is just the user id, unsigned. Anyone can set session=2 and be Bob.
   * @param {import("express").Request} req
   */
  const currentUserId = (req) => {
    const id = Number(parseCookies(req.headers.cookie)["session"]);
    return Number.isInteger(id) && id > 0 ? id : undefined;
  };
  /** @param {import("express").Response} res @param {number} id */
  const startSession = (res, id) => {
    res.setHeader("Set-Cookie", `session=${String(id)}; Path=/`); // no HttpOnly, SameSite or Secure
  };

  app.post("/signup", (req, res) => {
    const { username, email, password } = req.body ?? {};
    const result = db
      .prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)")
      .run(String(username), String(email), weakHash(String(password))); // FLAW (A02)
    res.status(201).json({ id: Number(result.lastInsertRowid) });
  });

  // FLAW (A03 Injection + A07): SQL built from strings, and no rate limit,
  // so passwords can be guessed at full speed.
  app.post("/login", (req, res) => {
    const { username, password } = req.body ?? {};
    const sql = `SELECT id, username FROM users WHERE username = '${String(username)}' AND password = '${weakHash(String(password))}'`;
    const user = /** @type {{ id: number, username: string } | undefined} */ (
      db.prepare(sql).get()
    );
    if (user === undefined) {
      res.status(401).json({ error: "Invalid username or password" });
      return;
    }
    startSession(res, user.id);
    res.json({ id: user.id, username: user.username });
  });

  // FLAW (A03 Injection): operator objects from JSON go straight into the
  // query, so {"password": {"$ne": null}} matches any password.
  app.post("/login-nosql", (req, res) => {
    const body = req.body ?? {};
    const user = userDocs.find((doc) =>
      matches(doc, { username: body.username, password: body.password }),
    );
    if (user === undefined) {
      res.status(401).json({ error: "Invalid username or password" });
      return;
    }
    startSession(res, Number(user["id"]));
    res.json({ id: user["id"], username: user["username"] });
  });

  // FLAW (A03 Injection): the search term is concatenated into SQL, so a
  // UNION SELECT can read other tables.
  app.get("/search", (req, res) => {
    const q = String(req.query["q"] ?? "");
    const rows = db
      .prepare("SELECT id, name, price FROM products WHERE name LIKE '%" + q + "%'")
      .all();
    res.json(rows);
  });

  app.post("/comments", (req, res) => {
    const { author, body } = req.body ?? {};
    db.prepare("INSERT INTO comments (author, body) VALUES (?, ?)").run(
      String(author),
      String(body),
    );
    res.status(201).json({ ok: true });
  });

  // FLAW (A03 Injection, stored XSS): comments are put into the page as raw
  // HTML, so a stored <script> runs for every visitor.
  app.get("/comments", (_req, res) => {
    const rows = /** @type {{ author: string, body: string }[]} */ (
      db.prepare("SELECT author, body FROM comments ORDER BY id").all()
    );
    const items = rows.map((c) => `<li><b>${raw(c.author)}</b>: ${raw(c.body)}</li>`).join("");
    res.type("html").send(`<!doctype html><title>Comments</title><ul>${items}</ul>`);
  });

  // FLAW (A03 Injection, reflected XSS): the name from the URL is echoed raw.
  app.get("/greet", (req, res) => {
    const name = String(req.query["name"] ?? "stranger");
    res.type("html").send(`<!doctype html><title>Hi</title><h1>Hello ${raw(name)}</h1>`);
  });

  // FLAW (A01 Broken Access Control, CSRF): no CSRF token, so any site the
  // user visits can submit this form with their cookie.
  app.post("/profile/email", (req, res) => {
    const userId = currentUserId(req);
    if (userId === undefined) {
      res.status(401).json({ error: "Log in first" });
      return;
    }
    db.prepare("UPDATE users SET email = ? WHERE id = ?").run(String(req.body?.email), userId);
    res.json({ ok: true });
  });

  // FLAW (A01 Broken Access Control, IDOR): any logged-in user can read any
  // note by changing the id; ownership is never checked.
  app.get("/notes/:id", (req, res) => {
    if (currentUserId(req) === undefined) {
      res.status(401).json({ error: "Log in first" });
      return;
    }
    const note = db
      .prepare("SELECT id, owner_id, title, body FROM notes WHERE id = ?")
      .get(Number(req.params.id));
    if (note === undefined) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    res.json(note);
  });

  // Preferences inherit from per-app defaults (a private object, so a
  // polluted prototype stays inside this app instance, not the test process).
  /** @type {{ theme: string, isAdmin?: boolean }} */
  const defaultPrefs = { theme: "light" };

  // FLAW (A08, prototype pollution): {"__proto__": {"isAdmin": true}} is
  // merged into the shared defaults, so every user becomes an admin.
  app.post("/preferences", (req, res) => {
    const prefs = /** @type {Record<string, unknown>} */ (Object.create(defaultPrefs));
    naiveMerge(prefs, req.body);
    res.json({ theme: prefs["theme"] });
  });

  // Shows whether a fresh preferences object (any user's) is an admin.
  app.get("/preferences/fresh", (_req, res) => {
    const fresh = /** @type {{ isAdmin?: unknown }} */ (Object.create(defaultPrefs));
    res.json({ isAdmin: fresh.isAdmin === true });
  });

  app.get("/boom", () => {
    throw new Error("Something broke while reading /srv/app/secret-config.json");
  });

  // FLAW (A05): errors are returned with their full stack trace and message.
  app.use(
    /**
     * @param {unknown} err
     * @param {import("express").Request} _req
     * @param {import("express").Response} res
     * @param {import("express").NextFunction} _next
     */
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- Express only treats a handler with FOUR parameters as an error handler
    (err, _req, res, _next) => {
      const error = err instanceof Error ? err : new Error(String(err));
      res
        .status(500)
        .type("text")
        .send(`${error.message}\n${error.stack ?? ""}`);
    },
  );

  return { app, db };
}
