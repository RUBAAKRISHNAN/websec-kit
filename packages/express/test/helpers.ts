import { Writable } from "node:stream";
import express, { type Express } from "express";
import express4 from "express4";
import pino from "pino";
import type { WebsecUserConfig } from "@websec-kit/core";
import { websec, type WebsecStack } from "../src/index";

/** Strong 40-character test secrets. */
export const STRONG = "t".repeat(40);
export const secrets = { SESSION_SECRET: STRONG, CSRF_SECRET: STRONG, JWT_SECRET: STRONG };

/** Relaxed mode: cookies without Secure, so supertest's cookie jar sends them back over http. */
export const testEnv = { NODE_ENV: "test", ...secrets };
/** Strict mode, as in production. */
export const strictEnv = { NODE_ENV: "production", ...secrets };

/** Both supported Express majors, for describe.each. */
export const expressVersions: [string, () => Express][] = [
  ["express 5", () => express()],
  ["express 4", () => express4()],
];

export interface LogEntry {
  level: number;
  msg?: string;
  reason?: string;
  requestId?: string;
  ip?: string;
  method?: string;
  path?: string;
  [key: string]: unknown;
}

/** A real pino logger that keeps every line in memory for assertions. */
export function captureLogger(): { logger: pino.Logger; entries: LogEntry[] } {
  const entries: LogEntry[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      for (const line of chunk.toString().split("\n")) {
        if (line.trim() !== "") entries.push(JSON.parse(line) as LogEntry);
      }
      callback();
    },
  });
  return { logger: pino({ level: "info" }, stream), entries };
}

export interface TestApp {
  app: Express;
  sec: WebsecStack;
  entries: LogEntry[];
  warnings: string[];
}

/**
 * Builds an app the way the README tells users to: websec() first, routes,
 * then notFound() and errorHandler() last.
 */
export function makeApp(
  createApp: () => Express,
  config: WebsecUserConfig = {},
  routes: (app: Express, sec: WebsecStack) => void = () => undefined,
  env: Record<string, string> = testEnv,
): TestApp {
  const { logger, entries } = captureLogger();
  const warnings: string[] = [];
  const sec = websec(
    { ...config, logging: { ...config.logging, logger } },
    { env, warn: (message) => warnings.push(message) },
  );
  const app = createApp();
  app.use(sec);
  routes(app, sec);
  app.use(sec.notFound());
  app.use(sec.errorHandler());
  return { app, sec, entries, warnings };
}

/** Blocked-request log entries only. */
export function blocked(entries: LogEntry[]): LogEntry[] {
  return entries.filter((entry) => entry.reason !== undefined);
}
