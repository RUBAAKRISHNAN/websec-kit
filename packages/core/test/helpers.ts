import { WebsecConfigError } from "../src/index";

/** Strong secrets for tests: 40 characters each. */
export const STRONG = "s".repeat(40);

export const prodEnv = {
  NODE_ENV: "production",
  SESSION_SECRET: STRONG,
  CSRF_SECRET: STRONG,
  JWT_SECRET: STRONG,
};

export const devEnv = { NODE_ENV: "development" };

/** A warn function that collects messages instead of printing them. */
export function collectWarnings(): { warn: (message: string) => void; messages: string[] } {
  const messages: string[] = [];
  return { warn: (message) => messages.push(message), messages };
}

/** Runs `fn`, expects a WebsecConfigError and returns it. */
export function catchConfigError(fn: () => unknown): WebsecConfigError {
  try {
    fn();
  } catch (error) {
    if (error instanceof WebsecConfigError) return error;
    throw error;
  }
  throw new Error("Expected a WebsecConfigError, but nothing was thrown");
}
