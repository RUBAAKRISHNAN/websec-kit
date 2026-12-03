/**
 * One problem found in a websec-kit config.
 *
 * `path` uses familiar JavaScript notation such as `cors.origins[1]`, so a
 * developer can find the wrong line in their config file straight away.
 */
export interface ConfigIssue {
  readonly path: string;
  readonly message: string;
}

/**
 * Thrown when a config is invalid or unsafe for the current environment.
 *
 * It always carries EVERY problem found, not just the first, so a developer
 * can fix their config in one pass instead of one error at a time.
 *
 * Messages never contain secret values (see resolveConfig.ts).
 */
export class WebsecConfigError extends Error {
  readonly issues: readonly ConfigIssue[];

  constructor(issues: readonly ConfigIssue[]) {
    const count = issues.length;
    const lines = issues.map((issue) => `  - ${issue.path || "(root)"}: ${issue.message}`);
    super(
      `Invalid websec-kit config (${String(count)} problem${count === 1 ? "" : "s"}):\n${lines.join("\n")}`,
    );
    this.name = "WebsecConfigError";
    this.issues = Object.freeze(issues.map((issue) => Object.freeze({ ...issue })));
  }
}

/**
 * Turns a path array like ["cors", "origins", 1] into "cors.origins[1]".
 */
export function formatPath(path: readonly PropertyKey[]): string {
  let result = "";
  for (const part of path) {
    if (typeof part === "number") {
      result += `[${String(part)}]`;
    } else {
      const key = String(part);
      if (/^[A-Za-z_$][\w$-]*$/.test(key)) {
        result += result === "" ? key : `.${key}`;
      } else {
        // Odd keys (spaces, newlines, quotes) are quoted and escaped, so a
        // key can't add fake lines to the error message.
        result += `[${JSON.stringify(key)}]`;
      }
    }
  }
  return result;
}
