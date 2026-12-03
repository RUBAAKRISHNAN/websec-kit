import type { ResolvedWebsecConfig } from "@websec-kit/core";
import pino, { type Logger } from "pino";

/**
 * The logger every step uses. With logging.logger set, we take a CHILD of
 * your pino logger so its output goes where yours goes, but with our
 * redaction paths and level. Otherwise a new pino logger writes JSON to
 * stdout. logging.enabled false = silent.
 */
export function createLogger(config: ResolvedWebsecConfig): Logger {
  const { logging } = config;
  const level = logging.enabled ? logging.level : "silent";
  const redact = { paths: [...logging.redact], censor: "[REDACTED]" };
  if (logging.logger !== undefined) {
    // The schema only checks the logger's shape (info/warn/error/child);
    // pino-http needs a real pino logger, which is what the docs ask for.
    const parent = logging.logger as unknown as Logger;
    return parent.child({}, { level, redact });
  }
  return pino({ level, redact });
}
