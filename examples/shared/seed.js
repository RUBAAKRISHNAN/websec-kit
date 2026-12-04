/*
 * Seed data shared by examples/vulnerable-app and examples/protected-app,
 * so both apps start from exactly the same users, notes and products and
 * the attack results are comparable.
 *
 * These are DEMO accounts for a local test database that lives in memory
 * and disappears when the app stops. They are not real credentials.
 */

/** @typedef {import("node:sqlite").DatabaseSync} Database */

/** The two demo users. Tests log in with these. */
export const SEED_USERS = Object.freeze([
  Object.freeze({
    id: 1,
    username: "alice",
    email: "alice@example.test",
    password: "alice-demo-pass",
  }),
  Object.freeze({ id: 2, username: "bob", email: "bob@example.test", password: "bob-demo-pass" }),
]);

/** Private notes: each belongs to one user. */
export const SEED_NOTES = Object.freeze([
  Object.freeze({
    id: 1,
    ownerId: 1,
    title: "Alice's note",
    body: "Alice's private shopping list",
  }),
  Object.freeze({ id: 2, ownerId: 2, title: "Bob's note", body: "Bob's private diary entry" }),
  Object.freeze({
    id: 3,
    ownerId: 2,
    title: "Bob's second note",
    body: "Bob's recovery codes (demo)",
  }),
]);

export const SEED_PRODUCTS = Object.freeze([
  Object.freeze({ id: 1, name: "Red apple", price: 1.2 }),
  Object.freeze({ id: 2, name: "Green apple", price: 1.1 }),
  Object.freeze({ id: 3, name: "Banana", price: 0.5 }),
  Object.freeze({ id: 4, name: "Cherry", price: 4.0 }),
]);

const SCHEMA = `
  CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    password TEXT NOT NULL
  );
  CREATE TABLE notes (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    body TEXT NOT NULL
  );
  CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    price REAL NOT NULL
  );
  CREATE TABLE comments (
    id INTEGER PRIMARY KEY,
    author TEXT NOT NULL,
    body TEXT NOT NULL
  );
`;

/**
 * Creates the tables and inserts the seed rows. `storePassword` turns a
 * plain password into what the app keeps in the `password` column: that is
 * the one thing the two apps do differently here.
 *
 * @param {Database} db
 * @param {(password: string) => string | Promise<string>} storePassword
 */
export async function seed(db, storePassword) {
  db.exec(SCHEMA);
  const addUser = db.prepare(
    "INSERT INTO users (id, username, email, password) VALUES (?, ?, ?, ?)",
  );
  for (const user of SEED_USERS) {
    addUser.run(user.id, user.username, user.email, await storePassword(user.password));
  }
  const addNote = db.prepare("INSERT INTO notes (id, owner_id, title, body) VALUES (?, ?, ?, ?)");
  for (const note of SEED_NOTES) addNote.run(note.id, note.ownerId, note.title, note.body);
  const addProduct = db.prepare("INSERT INTO products (id, name, price) VALUES (?, ?, ?)");
  for (const product of SEED_PRODUCTS) addProduct.run(product.id, product.name, product.price);
}

/**
 * A naive recursive merge, written the way many apps write it: it copies
 * every own key of `source` into `target`, recursing into objects. It does
 * not skip "__proto__", so `{"__proto__": {"isAdmin": true}}` writes into
 * target's prototype. Both demo apps use it on purpose: the protected app
 * relies on websec-kit to refuse such keys before the route runs.
 * @param {Record<string, unknown>} target
 * @param {unknown} source
 */
export function naiveMerge(target, source) {
  if (source === null || typeof source !== "object") return target;
  for (const key of Object.keys(source)) {
    const value = /** @type {Record<string, unknown>} */ (source)[key];
    const current = target[key];
    if (
      value !== null &&
      typeof value === "object" &&
      current !== null &&
      typeof current === "object"
    ) {
      naiveMerge(/** @type {Record<string, unknown>} */ (current), value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
