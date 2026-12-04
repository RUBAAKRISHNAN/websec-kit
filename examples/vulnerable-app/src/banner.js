// INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.

/** Shown on start, at the top of every source file and the README. */
export const BANNER = "INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.";

/** A loud, boxed version for the terminal. */
export function loudBanner() {
  const line = "!".repeat(BANNER.length + 8);
  return `${line}\n!!! ${BANNER} !!!\n${line}\n`;
}
