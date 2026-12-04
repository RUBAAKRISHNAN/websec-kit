import { randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Writable } from "node:stream";
import pino from "pino";
import { SEED_USERS } from "websec-demo-shared";

/*
 * Attack-test harness. It ONLY targets the two demo apps, started inside
 * this test process on 127.0.0.1 with port 0: there is no way to point it
 * at any other address.
 */

export type AppName = "vulnerable" | "protected";
export const APPS: readonly AppName[] = ["vulnerable", "protected"];

export interface LogEntry {
  reason?: string;
  msg?: string;
  [key: string]: unknown;
}

export interface Target {
  name: AppName;
  /** http://127.0.0.1:<port>, chosen by the OS. */
  url: string;
  /** The app's own database, so tests can check what was stored. */
  db: DatabaseSync;
  /** What the protected app logged (always empty for the vulnerable app). */
  logs: LogEntry[];
  close(): Promise<void>;
}

/** Fresh random test secrets: never real ones, never reused between runs. */
export function testSecrets(): Record<string, string> {
  const secret = () => randomBytes(32).toString("base64url");
  return {
    NODE_ENV: "production",
    SESSION_SECRET: secret(),
    CSRF_SECRET: secret(),
    JWT_SECRET: secret(),
  };
}

function captureLogger() {
  const logs: LogEntry[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      for (const line of chunk.toString().split("\n")) {
        if (line.trim() !== "") logs.push(JSON.parse(line) as LogEntry);
      }
      callback();
    },
  });
  return { logger: pino({ level: "info" }, stream), logs };
}

interface Started {
  url: string;
  db: DatabaseSync;
  close(): Promise<void>;
}
const quiet = () => undefined;

/** Starts one demo app on loopback. `limitsDemo` turns on the protected app's limits-demo routes. */
export async function startApp(
  name: AppName,
  options: { limitsDemo?: boolean } = {},
): Promise<Target> {
  if (name === "vulnerable") {
    const { start } = await import("vulnerable-app/start");
    const app: Started = await start({ port: 0, log: quiet, env: {} });
    return { name, logs: [], ...app, close: () => app.close() };
  }
  const { start } = await import("protected-app/start");
  const { logger, logs } = captureLogger();
  const app: Started = await start({
    port: 0,
    log: quiet,
    env: testSecrets(),
    logger,
    limitsDemo: options.limitsDemo ?? false,
  });
  return { name, logs, ...app, close: () => app.close() };
}

export interface Reply {
  status: number;
  headers: Headers;
  text: string;
  /** The body parsed as JSON (the caller states the shape it expects). */
  json(): unknown;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  /** Sent as JSON. */
  json?: unknown;
  /**
   * JSON text sent exactly as given, for payloads JSON.stringify can't
   * produce from an object literal (an own "__proto__" key).
   */
  rawJson?: string;
  /** Sent as an HTML form (application/x-www-form-urlencoded). */
  form?: Record<string, string>;
  /** Attach a fresh CSRF token (protected app only), as the real page would. */
  csrf?: boolean;
  /** Send no cookies (a different browser). */
  noCookies?: boolean;
}

/**
 * A tiny browser stand-in: keeps cookies between requests (including
 * __Host- cookies, which a real browser only sends over https; here the
 * test plays the browser) and never follows redirects.
 */
export class Client {
  readonly cookies = new Map<string, string>();
  constructor(readonly target: Target) {}

  cookieHeader(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }

  async csrfToken(): Promise<string | undefined> {
    if (this.target.name === "vulnerable") return undefined; // it has no CSRF protection at all
    const reply = await this.request("/csrf-token");
    return (reply.json() as { csrfToken: string }).csrfToken;
  }

  async request(path: string, options: RequestOptions = {}): Promise<Reply> {
    const headers: Record<string, string> = { ...options.headers };
    let body: string | undefined;
    if (options.json !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(options.json);
    } else if (options.rawJson !== undefined) {
      headers["content-type"] = "application/json";
      body = options.rawJson;
    } else if (options.form !== undefined) {
      headers["content-type"] = "application/x-www-form-urlencoded";
      body = new URLSearchParams(options.form).toString();
    }
    if (options.csrf === true) {
      const token = await this.csrfToken();
      if (token !== undefined) headers["x-csrf-token"] = token;
    }
    if (options.noCookies !== true && this.cookies.size > 0)
      headers["cookie"] = this.cookieHeader();
    const response = await fetch(new URL(path, this.target.url), {
      method: options.method ?? (body === undefined ? "GET" : "POST"),
      headers,
      redirect: "manual",
      ...(body === undefined ? {} : { body }),
    });
    for (const cookie of response.headers.getSetCookie()) {
      const [pair = ""] = cookie.split(";");
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (/max-age=0|expires=thu, 01 jan 1970/i.test(cookie) || value === "")
        this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    const text = await response.text();
    return {
      status: response.status,
      headers: response.headers,
      text,
      json: (): unknown => JSON.parse(text),
    };
  }

  /** Logs in through the normal form, with a CSRF token where the app needs one. */
  async login(username: "alice" | "bob"): Promise<Reply> {
    const user = SEED_USERS.find((u) => u.username === username);
    if (user === undefined) throw new Error(`no seed user ${username}`);
    return this.request("/login", {
      json: { username, password: user.password },
      csrf: true,
    });
  }
}
