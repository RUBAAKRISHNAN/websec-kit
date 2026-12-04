import { createApp } from "./app.js";

/**
 * Starts the protected app. Defaults to 127.0.0.1 and an OS-chosen port.
 *
 * @param {{
 *   port?: number,
 *   host?: string,
 *   env?: Record<string, string | undefined>,
 *   logger?: Parameters<typeof createApp>[0] extends infer O ? (O extends { logger?: infer L } ? L : never) : never,
 *   limitsDemo?: boolean,
 *   log?: (text: string) => void,
 * }} [options]
 */
export async function start(options = {}) {
  const { port = 0, host = "127.0.0.1", log = (t) => process.stderr.write(t) } = options;
  const { app, db } = await createApp({
    ...(options.env === undefined ? {} : { env: options.env }),
    ...(options.logger === undefined ? {} : { logger: options.logger }),
    ...(options.limitsDemo === undefined ? {} : { limitsDemo: options.limitsDemo }),
  });
  /** @type {import("node:http").Server} */
  const server = await new Promise((resolve, reject) => {
    const s = app.listen(port, host, () => resolve(s));
    s.on("error", reject);
  });
  const address = server.address();
  const actualPort = typeof address === "object" && address !== null ? address.port : port;
  const url = `http://${host.includes(":") ? `[${host}]` : host}:${String(actualPort)}`;
  log(`protected-app listening on ${url}\n`);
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
