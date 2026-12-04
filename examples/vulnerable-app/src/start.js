// INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.

import { createApp, refuseProduction } from "./app.js";
import { loudBanner } from "./banner.js";

/** The only host names accepted; both listen on 127.0.0.1 (IPv4 loopback). */
const LOOPBACK = new Set(["127.0.0.1", "localhost"]);

/**
 * Starts the vulnerable app on the loopback interface only.
 * Refuses NODE_ENV=production and any non-loopback host.
 *
 * @param {{ port?: number, host?: string, env?: Record<string, string | undefined>, log?: (text: string) => void }} [options]
 */
export async function start(options = {}) {
  const {
    port = 0,
    host = "127.0.0.1",
    env = process.env,
    log = (t) => process.stderr.write(t),
  } = options;
  // The passed env (for tests) AND the real process environment are checked.
  refuseProduction(env);
  if (!LOOPBACK.has(host)) {
    throw new Error(
      `vulnerable-app only listens on 127.0.0.1 (loopback). Refusing host "${host}": it is INTENTIONALLY INSECURE.`,
    );
  }
  const { app, db } = await createApp();
  const listenHost = "127.0.0.1"; // "localhost" may resolve to ::1; always IPv4 loopback
  /** @type {import("node:http").Server} */
  const server = await new Promise((resolve, reject) => {
    const s = app.listen(port, listenHost, () => resolve(s));
    s.on("error", reject);
  });
  const address = server.address();
  const actualPort = typeof address === "object" && address !== null ? address.port : port;
  const url = `http://${listenHost}:${String(actualPort)}`;
  log(loudBanner());
  log(`vulnerable-app listening on ${url}\n`);
  return {
    url,
    app,
    db,
    /** @returns {Promise<void>} */
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => {
          db.close();
          if (error) reject(error);
          else resolve();
        });
      }),
  };
}
