/*
 * protected-app: the same routes as examples/vulnerable-app, written the
 * way websec-kit's README teaches. Each "SAFE:" comment says what stops
 * the matching attack.
 */

import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { sanitizeHtml } from "@websec-kit/frontend";
import express from "express";
import { naiveMerge, seed } from "websec-demo-shared";
import { hashPassword, verifyPassword, websec } from "websec-kit";
import * as z from "zod";
import { createSessions } from "./sessions.js";

/**
 * Escapes text for HTML. Used for every value put into a page that is NOT
 * meant to contain markup (names, titles).
 * @param {string} text
 */
export function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (c) => `&#${String(c.charCodeAt(0))};`);
}

const username = z.string().trim().min(1).max(64);
const password = z.string().min(1).max(256);

/**
 * Builds the protected app with a fresh in-memory database.
 *
 * @param {{
 *   env?: Record<string, string | undefined>,
 *   logger?: NonNullable<NonNullable<import("websec-kit").WebsecUserConfig["logging"]>["logger"]>,
 *   limitsDemo?: boolean,
 * }} [options]
 *   env: where NODE_ENV and the secrets come from (default process.env).
 *   logger: a pino logger to use. limitsDemo: TESTS ONLY, see below.
 */
export async function createApp(options = {}) {
  const db = new DatabaseSync(":memory:");
  // SAFE (passwords): argon2id with a random salt per password (hashPassword).
  await seed(db, hashPassword);
  const sessions = createSessions();
  /** A real argon2id hash of a random value, compared against for unknown users. */
  const dummyHash = hashPassword(randomBytes(32).toString("base64url"));

  const app = express();
  const security = websec(
    {
      // CSRF tokens are bound to the server-side session.
      csrf: { getSessionIdentifier: (req) => sessions.idOf(req) ?? "" },
      ...(options.logger === undefined ? {} : { logging: { logger: options.logger } }),
    },
    { env: options.env ?? process.env },
  );
  // SAFE (headers, CORS, body limits, NoSQL keys, HTML, CSRF, global rate
  // limit, no X-Powered-By): websec's fixed-order stack, before any route.
  app.use(security);

  /** Sets a cookie with websec's safe defaults (HttpOnly, Secure, SameSite, __Host-). */
  /** @param {import("express").Response} res */
  const cookieSetter = (res) => (/** @type {string} */ name, /** @type {string} */ value) =>
    security.secureCookie(res, name, value); // returns the final name, e.g. "__Host-sid"
  // Every visitor gets an (anonymous) session, so the login form has a CSRF token too.
  app.use((req, res, next) => {
    sessions.ensure(req, cookieSetter(res));
    next();
  });

  // SAFE (caching): the page goes out with each visitor's session cookie, so
  // no browser or shared cache may store it (express.static would otherwise
  // send "public, max-age=0").
  app.use(
    express.static(fileURLToPath(new URL("../public", import.meta.url)), {
      setHeaders: (res) => res.setHeader("Cache-Control", "no-store"),
    }),
  );
  app.get("/csrf-token", security.csrfRoute());

  // SAFE (authentication): only a session the server created, holding a user id.
  const requireAuth = security.requireAuth((req) => {
    const userId = sessions.get(req)?.userId;
    return userId === null || userId === undefined ? null : { id: userId };
  });

  app.post(
    "/signup",
    security.authLimiter(),
    security.validate({
      body: z.object({
        username: z.string().regex(/^[a-z0-9_]{3,32}$/),
        email: z.email(),
        password: z.string().min(12).max(256),
      }),
    }),
    async (req, res) => {
      const body = /** @type {{ username: string, email: string, password: string }} */ (req.body);
      // SAFE (SQL): a parameterized query. Parameters, not websec-kit, are what
      // stop SQL injection; validation and logging are a second layer.
      const hash = await hashPassword(body.password);
      // A taken name is a clear 409, not a crash (500). This still tells the
      // caller the name exists, as every open signup form does; the auth
      // limiter keeps that slow.
      // (ON CONFLICT DO NOTHING: no row is written and changes is 0.)
      const result = db
        .prepare(
          "INSERT INTO users (username, email, password) VALUES (?, ?, ?) ON CONFLICT(username) DO NOTHING",
        )
        .run(body.username, body.email, hash);
      if (result.changes === 0) {
        res.status(409).json({ error: "That username is taken" });
        return;
      }
      res.status(201).json({ id: Number(result.lastInsertRowid) });
    },
  );

  /**
   * Shared by both login routes: look the user up with a PARAMETERIZED query,
   * check the argon2id hash, then start a fresh session.
   * @param {import("express").Request} req
   * @param {import("express").Response} res
   */
  async function login(req, res) {
    const body = /** @type {{ username: string, password: string }} */ (req.body);
    const user = /** @type {{ id: number, username: string, password: string } | undefined} */ (
      db.prepare("SELECT id, username, password FROM users WHERE username = ?").get(body.username)
    );
    // An unknown user is checked against a dummy hash, so the answer takes
    // as long as a wrong password and the timing doesn't reveal which names exist.
    const valid = await verifyPassword(user?.password ?? (await dummyHash), body.password);
    if (user === undefined || !valid) {
      res.status(401).json({ error: "Invalid username or password" });
      return;
    }
    sessions.login(req, cookieSetter(res), user.id);
    res.json({ id: user.id, username: user.username });
  }
  const loginSchema = security.validate({ body: z.object({ username, password }) });

  // SAFE (brute force): authLimiter, 5 attempts per 15 minutes per IP.
  // SAFE (SQL injection): parameterized query in login().
  app.post("/login", security.authLimiter(), loginSchema, login);

  // SAFE (NoSQL operator injection): websec blocks "$" keys before any route
  // runs ({"$ne": null} gets 400 NOSQL_KEY_BLOCKED), and the schema only
  // accepts strings. (This app has no document store: the route shares the
  // SQL login() above. What it demonstrates is the "$" operator blocking.)
  app.post("/login-nosql", security.authLimiter(), loginSchema, login);

  app.get(
    "/search",
    security.validate({ query: z.object({ q: z.string().max(100).default("") }) }),
    (req, res) => {
      const q = String(req.query["q"] ?? "");
      // SAFE (SQL): the search term is a parameter, never part of the SQL text.
      const rows = db
        .prepare("SELECT id, name, price FROM products WHERE name LIKE ? ESCAPE '\\'")
        .all(`%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`);
      res.json(rows);
    },
  );

  app.post(
    "/comments",
    security.validate({
      body: z.object({ author: z.string().min(1).max(50), body: z.string().min(1).max(2000) }),
    }),
    (req, res) => {
      const body = /** @type {{ author: string, body: string }} */ (req.body);
      db.prepare("INSERT INTO comments (author, body) VALUES (?, ?)").run(body.author, body.body);
      res.status(201).json({ ok: true });
    },
  );

  // SAFE (stored XSS): websec already cleans HTML in request bodies; on
  // output the comment goes through the kit's sanitizer (basic formatting
  // only) and the author name is escaped.
  app.get("/comments", (_req, res) => {
    const rows = /** @type {{ author: string, body: string }[]} */ (
      db.prepare("SELECT author, body FROM comments ORDER BY id").all()
    );
    const items = rows
      .map((c) => `<li><b>${escapeHtml(c.author)}</b>: ${sanitizeHtml(c.body)}</li>`)
      .join("");
    res.type("html").send(`<!doctype html><title>Comments</title><ul>${items}</ul>`);
  });

  // SAFE (reflected XSS): the name is escaped.
  app.get(
    "/greet",
    security.validate({ query: z.object({ name: z.string().max(100).default("stranger") }) }),
    (req, res) => {
      const name = String(req.query["name"] ?? "stranger");
      // Semgrep doesn't know escapeHtml() (above) is an HTML encoder; it encodes
      // & < > " ' and tests/attacks/xss-reflected.test.ts proves the escaping.
      // nosemgrep: javascript.express.security.injection.raw-html-format.raw-html-format
      res.type("html").send(`<!doctype html><title>Hi</title><h1>Hello ${escapeHtml(name)}</h1>`);
    },
  );

  // SAFE (CSRF): websec's CSRF check runs for every POST before this route;
  // a forged form has no valid token and gets 403.
  app.post(
    "/profile/email",
    requireAuth,
    security.validate({ body: z.object({ email: z.email() }) }),
    (req, res) => {
      const body = /** @type {{ email: string }} */ (req.body);
      const userId = Number(/** @type {{ user?: { id: unknown } }} */ (req).user?.id);
      db.prepare("UPDATE users SET email = ? WHERE id = ?").run(body.email, userId);
      res.json({ ok: true });
    },
  );

  const noteId = security.validate({ params: z.object({ id: z.string().regex(/^\d{1,9}$/) }) });
  /** @param {import("express").Request} req */
  const noteOwner = (req) => {
    const row = /** @type {{ owner_id: number } | undefined} */ (
      db.prepare("SELECT owner_id FROM notes WHERE id = ?").get(Number(req.params["id"]))
    );
    return row?.owner_id;
  };

  // SAFE (IDOR): requireOwner compares the note's owner with the logged-in user.
  app.get("/notes/:id", requireAuth, noteId, security.requireOwner(noteOwner), (req, res) => {
    res.json(
      db
        .prepare("SELECT id, owner_id, title, body FROM notes WHERE id = ?")
        .get(Number(req.params["id"])),
    );
  });

  // Preferences inherit from per-app defaults (a private object, so a
  // polluted prototype stays inside this app instance, not the test process).
  /** @type {{ theme: string, isAdmin?: boolean }} */
  const defaultPrefs = { theme: "light" };

  // SAFE (prototype pollution): the same naive merge as the vulnerable app,
  // but websec refuses "__proto__" keys with 400 before this route runs.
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

  // SAFE (information leakage): errorHandler() answers with a generic message.
  app.get("/boom", () => {
    throw new Error("Something broke while reading /srv/app/secret-config.json");
  });

  if (options.limitsDemo === true) {
    // TESTS ONLY (tests/attacks/limits.test.ts). Two routes that use the kit
    // but repeat the mistakes the kit CANNOT catch, to document its limits.
    // Never enabled by default.

    // LIMIT 1: no requireOwner, so any logged-in user reads any note.
    app.get("/limits/note-without-owner-check/:id", requireAuth, noteId, (req, res) => {
      res.json(
        db
          .prepare("SELECT id, owner_id, title, body FROM notes WHERE id = ?")
          .get(Number(req.params["id"])),
      );
    });
    // LIMIT 2: validated input, but SQL still built by concatenation.
    app.get(
      "/limits/search-concat",
      security.validate({ query: z.object({ q: z.string().max(100) }) }),
      (req, res) => {
        const q = String(req.query["q"] ?? "");
        res.json(
          db.prepare("SELECT id, name, price FROM products WHERE name LIKE '%" + q + "%'").all(),
        );
      },
    );
  }

  // After all routes: JSON 404, then the error handler LAST.
  app.use(security.notFound());
  app.use(security.errorHandler());

  return { app, db, security };
}
