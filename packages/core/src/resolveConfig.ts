import { randomBytes } from "node:crypto";
import { inspect } from "node:util";
import * as z from "zod";
import { defaults } from "./defaults";
import { formatPath, WebsecConfigError, type ConfigIssue } from "./errors";
import { deepFreeze, deepMerge, isPlainObject } from "./merge";
import { websecConfigSchema } from "./schema";
import type {
  CookiesConfig,
  CorsConfig,
  EnvConfig,
  EnvSource,
  ResolveOptions,
  ResolvedWebsecConfig,
  WebsecConfig,
  WebsecUserConfig,
} from "./types";
import { isLocalOrigin } from "./validators";

/**
 * Turns user config into the final, frozen config every middleware reads.
 *
 * 1. Merge the user's config over the defaults (merge.ts rules).
 * 2. Validate with zod and report EVERY problem at once.
 * 3. Apply environment rules. Strict (production) rules apply unless
 *    NODE_ENV is exactly "development" or "test"; see detectMode().
 * 4. Attach secrets in a way that can't leak into logs, then deep-freeze.
 */
export function resolveConfig(
  userConfig?: WebsecUserConfig,
  options: ResolveOptions = {},
): ResolvedWebsecConfig {
  const env = options.env ?? process.env;
  const warn =
    options.warn ??
    ((message: string) => {
      console.warn(message);
    });
  const mode = detectMode(env);
  const { strict } = mode;

  // 1. Merge (throws on prototype-pollution keys, cycles and over-deep input).
  const merged = deepMerge(defaults, userConfig);

  // Options removed in 0.1.0 get their own message instead of "unrecognized key".
  const removed = removedOptions(merged);
  if (removed.length > 0) throw new WebsecConfigError(removed);

  // 2. Validate.
  // reportInput: keep the offending value on each issue so the message can
  // show what was received. Config values are not secrets (those come from env).
  const parsed = websecConfigSchema.safeParse(merged, { reportInput: true });
  if (!parsed.success) {
    // Also report environment problems now, for every section that IS
    // valid, so the developer sees all problems in one run.
    throw new WebsecConfigError(
      explainMode(mode, [
        ...zodIssuesToConfigIssues(parsed.error.issues),
        ...bestEffortEnvironmentIssues(merged, env, strict),
      ]),
    );
  }
  const config = parsed.data;

  // 3. Environment rules.
  const issues: ConfigIssue[] = [];
  const secure = resolveSecure(config.cookies, strict, issues);
  if (strict) checkProductionOrigins(config.cors, issues);
  const secrets = config.env.enabled ? collectSecrets(config.env, env, strict, issues, warn) : {};
  if (issues.length > 0) throw new WebsecConfigError(explainMode(mode, issues));
  if (mode.note !== undefined) warn(`websec-kit: ${mode.note}`);
  if (strict) warnAboutRiskyProductionChoices(config, warn);

  // 4. Build the resolved object.
  const resolved = {
    ...config,
    cookies: {
      ...config.cookies,
      secure,
      prefix: usesHostPrefix(config.cookies, secure) ? ("__Host-" as const) : ("" as const),
    },
    strict,
  };
  return deepFreeze(withHiddenSecrets(resolved, redactedSecrets(secrets)));
}

interface Mode {
  /** true = production rules (secure cookies, real secrets required). */
  strict: boolean;
  /** Set when strict mode was chosen because NODE_ENV was unset or unknown. */
  note?: string;
}

/**
 * Fail closed: strict (production) rules apply unless NODE_ENV, trimmed and
 * in any letter case, is exactly "development" or "test". A server deployed
 * without NODE_ENV, or with a typo like "prod" or "dev", therefore gets the
 * strict rules instead of temporary secrets and non-secure cookies.
 */
function detectMode(env: EnvSource): Mode {
  const raw = env["NODE_ENV"] ?? "";
  const nodeEnv = raw.trim().toLowerCase();
  if (nodeEnv === "development" || nodeEnv === "test") return { strict: false };
  if (nodeEnv === "production") return { strict: true };
  const fix =
    "For local work run with NODE_ENV=development. " +
    "For deployment set NODE_ENV=production and the required secrets.";
  if (nodeEnv === "") {
    return {
      strict: true,
      note: `NODE_ENV is not set, so websec-kit is using production rules. ${fix}`,
    };
  }
  return {
    strict: true,
    note: `NODE_ENV is ${JSON.stringify(raw)}, which is not "development" or "test", so websec-kit is using production rules. ${fix}`,
  };
}

/** Puts the NODE_ENV explanation first when strict mode was chosen implicitly. */
function explainMode(mode: Mode, issues: ConfigIssue[]): ConfigIssue[] {
  if (mode.note === undefined || issues.length === 0) return issues;
  return [{ path: "NODE_ENV", message: mode.note }, ...issues];
}

/** Runs the environment rules on each config section that validates on its own. */
function bestEffortEnvironmentIssues(
  merged: Record<string, unknown>,
  env: EnvSource,
  strict: boolean,
): ConfigIssue[] {
  const issues: ConfigIssue[] = [];
  const { shape } = websecConfigSchema;
  const cookies = shape.cookies.safeParse(merged["cookies"]);
  if (cookies.success) resolveSecure(cookies.data, strict, issues);
  const cors = shape.cors.safeParse(merged["cors"]);
  if (strict && cors.success) checkProductionOrigins(cors.data, issues);
  const envConfig = shape.env.safeParse(merged["env"]);
  if (envConfig.success && envConfig.data.enabled) {
    // No warnings here: we are about to throw anyway.
    collectSecrets(envConfig.data, env, strict, issues, () => undefined);
  }
  return issues;
}

/**
 * Choices that are allowed in strict (production) mode but weaken protection. They are
 * warnings, not errors, because each has legitimate uses.
 */
function warnAboutRiskyProductionChoices(config: WebsecConfig, warn: (m: string) => void): void {
  if (config.rateLimit.enabled && config.rateLimit.store === undefined) {
    warn(
      "websec-kit: Rate limits are per-process. Set rateLimit.store if you run more than one instance.",
    );
  }
  if (config.trustProxy === true) {
    warn(
      "websec-kit: trustProxy is true, so the client IP comes from X-Forwarded-For. Anyone who " +
        "can reach the app directly can fake their IP and dodge rate limits. Prefer a hop " +
        "count (e.g. 1) or your proxy's subnet.",
    );
  }
  if (!config.env.enabled) {
    warn(
      "websec-kit: env checks are disabled in strict (production) mode; secrets are not being verified.",
    );
  }
  if (config.cookies.hostPrefix && !usesHostPrefix(config.cookies, true)) {
    warn(
      'websec-kit: the "__Host-" cookie prefix is off because cookies.domain or a non-"/" ' +
        "cookies.path is set, so subdomains can overwrite these cookies.",
    );
  }
}

/**
 * Adds `secrets` as a NON-enumerable property: Object.keys, object spread and
 * JSON.stringify skip it, so passing the whole config to a logger can't leak it.
 */
function withHiddenSecrets<T extends object>(
  target: T,
  secrets: Readonly<Record<string, string>>,
): T & { readonly secrets: Readonly<Record<string, string>> } {
  Object.defineProperty(target, "secrets", { value: secrets, enumerable: false });
  // defineProperty can't express the new property in its return type, so we
  // state it here; the line above is what makes it true.
  return target as T & { readonly secrets: Readonly<Record<string, string>> };
}

// ---- Removed options ----------------------------------------------------

/**
 * Options that were accepted but never did anything. They were removed so
 * that no setting can look like it switched a protection off when it didn't.
 */
const REMOVED_OPTIONS = [
  ["cookies", "enabled"],
  ["access", "enabled"],
  ["validation", "enabled"],
] as const;

/** One issue for every removed option present in the (merged) config. */
function removedOptions(merged: unknown): ConfigIssue[] {
  if (!isPlainObject(merged)) return [];
  return REMOVED_OPTIONS.filter(([section, key]) => {
    const value = merged[section];
    return isPlainObject(value) && Object.hasOwn(value, key);
  }).map(([section, key]) => ({
    path: `${section}.${key}`,
    message: "was removed in 0.1.0: it never switched anything off. Remove it from your config.",
  }));
}

// ---- Cookies ------------------------------------------------------------

/** Turns `secure: "auto"` into a boolean and enforces HTTPS cookies in strict (production) mode. */
function resolveSecure(cookies: CookiesConfig, strict: boolean, issues: ConfigIssue[]): boolean {
  const { secure, sameSite } = cookies;
  if (strict) {
    if (secure === false) {
      issues.push({
        path: "cookies.secure",
        message:
          "must not be false in strict (production) mode: cookies would be sent over plain HTTP. " +
          'Remove the option or set it to "auto" or true.',
      });
    }
    return true;
  }
  // Development: "auto" means false, so cookies work on http://localhost.
  const resolved = secure === "auto" ? false : secure;
  if (sameSite === "none" && !resolved) {
    issues.push({
      path: "cookies.sameSite",
      message:
        'sameSite "none" requires secure cookies (browsers reject it otherwise). ' +
        'Set cookies.secure to true, or use "lax".',
    });
  }
  return resolved;
}

/**
 * "__Host-" cookies must be Secure, have Path=/ and no Domain. Browsers
 * reject a "__Host-" cookie that breaks these rules, so we only add the
 * prefix when all three hold.
 */
function usesHostPrefix(cookies: CookiesConfig, secure: boolean): boolean {
  const { hostPrefix, path, domain } = cookies;
  return hostPrefix && secure && path === "/" && domain === undefined;
}

// ---- CORS ---------------------------------------------------------------

/** In production, cross-origin access over plain http:// is only allowed for localhost. */
function checkProductionOrigins(cors: CorsConfig, issues: ConfigIssue[]): void {
  cors.origins.forEach((origin, index) => {
    if (origin.startsWith("http://") && !isLocalOrigin(origin)) {
      issues.push({
        path: `cors.origins[${String(index)}]`,
        message: `"${origin}" uses http:// in strict (production) mode. Use "${origin.replace("http://", "https://")}".`,
      });
    }
  });
}

// ---- Secrets ------------------------------------------------------------

/**
 * Reads every required secret. Production: a missing or short secret is an
 * error. Development: it is a warning, and a temporary random secret is used
 * so the app still starts.
 *
 * Messages name the variable and its LENGTH only, never its value.
 */
function collectSecrets(
  envConfig: EnvConfig,
  env: EnvSource,
  strict: boolean,
  issues: ConfigIssue[],
  warn: (message: string) => void,
): Record<string, string> {
  const { requiredSecrets, minSecretLength } = envConfig;
  const secrets: Record<string, string> = {};

  for (const name of requiredSecrets) {
    // Own string properties only: never pick up something inherited.
    const raw = Object.hasOwn(env, name) ? env[name] : undefined;
    const value = typeof raw === "string" ? raw : undefined;
    let problem: string | undefined;
    if (value === undefined || value.trim() === "") {
      problem = "is not set (or is blank)";
    } else if (value.length < minSecretLength) {
      problem = `is too short (${String(value.length)} characters, need at least ${String(minSecretLength)})`;
    }
    if (problem === undefined && value !== undefined) {
      secrets[name] = value;
      continue;
    }

    if (strict) {
      issues.push({
        path: `env.${name}`,
        message: `${name} ${String(problem)}. Set it to a random value of at least ${String(minSecretLength)} characters.`,
      });
    } else {
      warn(
        `websec-kit: ${name} ${String(problem)}. Using a temporary random secret for this process only, ` +
          "so sessions and tokens will not survive a restart. Set it in your .env file.",
      );
      // 32 random bytes from the OS CSPRNG, base64url = 43 characters.
      secrets[name] = randomBytes(32).toString("base64url");
    }
  }
  return secrets;
}

/**
 * Wraps the secret values so that JSON.stringify and console.log/util.inspect
 * print "[REDACTED]" instead of the values. Direct access
 * (`config.secrets.CSRF_SECRET`) still works.
 *
 * Limit: this stops ACCIDENTAL leaks (logging the config). Code that copies
 * the object on purpose, e.g. `{ ...config.secrets }`, still gets the values.
 */
function redactedSecrets(values: Record<string, string>): Readonly<Record<string, string>> {
  const holder: Record<string, string> = { ...values };
  Object.defineProperty(holder, "toJSON", { value: () => "[REDACTED]", enumerable: false });
  Object.defineProperty(holder, inspect.custom, { value: () => "[REDACTED]", enumerable: false });
  return Object.freeze(holder);
}

// ---- zod issues -> readable issues --------------------------------------

/** Converts zod's issues into `{ path, message }` pairs a developer can act on. */
function zodIssuesToConfigIssues(zodIssues: readonly z.core.$ZodIssue[]): ConfigIssue[] {
  const result: ConfigIssue[] = [];
  for (const issue of zodIssues) {
    if (issue.code === "unrecognized_keys") {
      // One readable line per unknown key, listing what IS allowed there.
      const valid = validKeysAt(issue.path).join(", ");
      for (const key of issue.keys) {
        result.push({
          path: formatPath([...issue.path, key]),
          message: `unknown option. Valid options here: ${valid}.`,
        });
      }
    } else {
      // zod 4 already narrows union errors to the branch whose type matched,
      // e.g. "trustProxy[0]: must be an IP ...", so no special case is needed.
      result.push({ path: formatPath(issue.path), message: withReceived(issue) });
    }
  }
  return result;
}

/**
 * Adds the received value to messages like "Too small: expected number to be >0",
 * e.g. "... (received -1)". Type errors already say what was received, and
 * our custom messages already quote the value, so those are left alone.
 */
function withReceived(issue: z.core.$ZodIssue): string {
  const { input } = issue;
  const isPrimitive = ["string", "number", "boolean"].includes(typeof input);
  const alreadyShown = issue.message.includes("received");
  if (issue.code === "invalid_type" || issue.code === "custom" || !isPrimitive || alreadyShown) {
    return issue.message;
  }
  const shown = JSON.stringify(input);
  const short = shown.length > 60 ? `${shown.slice(0, 57)}...` : shown;
  return `${issue.message} (received ${short})`;
}

/** Lists the option names the schema allows at `path` (for unknown-key messages). */
function validKeysAt(path: readonly PropertyKey[]): string[] {
  let schema: unknown = websecConfigSchema;
  for (const part of path) {
    if (!(schema instanceof z.ZodObject)) return [];
    schema = (schema.shape as Record<string, unknown>)[String(part)];
  }
  return schema instanceof z.ZodObject ? Object.keys(schema.shape) : [];
}
