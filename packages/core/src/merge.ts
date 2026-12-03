import { formatPath, WebsecConfigError, type ConfigIssue } from "./errors";

/*
 * Merge rules for user config over the defaults
 * ---------------------------------------------
 * 1. Plain objects merge deeply: a user can change one option and keep
 *    every other default in that section.
 * 2. Arrays are REPLACED, never merged. If arrays were merged, a user could
 *    never remove a default item (for example a CORS origin or a CSP
 *    source). Replacing is predictable: what you write is what you get.
 * 3. `undefined` never overrides a default. A value that is "not set" must
 *    not switch a protection off by accident.
 * 4. `null` IS a value. It is used on purpose, e.g. to remove a CSP
 *    directive.
 * 5. The keys `__proto__`, `constructor` and `prototype` are rejected
 *    anywhere in user input. Config often comes from JSON files or
 *    environment parsing; these keys are the classic way to pollute
 *    `Object.prototype` and change the behaviour of the whole process.
 * 6. Inputs are never mutated. The result is built from fresh objects and
 *    copied arrays, so the shared defaults can never be changed by one
 *    caller and leak into the next.
 * 7. Input is read once into a snapshot (see `snapshot`), so getters and
 *    Proxies cannot show one value to the check and another to the merge.
 *    Circular and very deep input is rejected with a clear error.
 *
 * Values that are not plain objects (class instances, functions, dates)
 * are copied as-is here; the zod schema then rejects them.
 */

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** True for `{}` literals and `Object.create(null)` objects only. */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Config is never this deep; anything deeper is a mistake or an attack. */
const MAX_DEPTH = 20;

/**
 * Copies user input ONCE into fresh plain objects and arrays, and collects
 * every forbidden key, cycle and over-deep value with its path.
 *
 * Why a snapshot: a getter or Proxy could return a harmless value when we
 * check it and a dangerous one when we merge it. Reading each property
 * exactly once, and only working on the copy afterwards, closes that gap.
 *
 * `Object.keys` lists an own "__proto__" key created by `JSON.parse`, which
 * is exactly the dangerous case.
 */
function snapshot(
  value: unknown,
  path: PropertyKey[],
  issues: ConfigIssue[],
  seen: Set<object>,
): unknown {
  if (typeof value !== "object" || value === null) return value;
  if (seen.has(value)) {
    issues.push({ path: formatPath(path), message: "refers back to itself (circular config)." });
    return undefined;
  }
  if (path.length >= MAX_DEPTH) {
    issues.push({
      path: formatPath(path),
      message: `is nested too deeply (max ${String(MAX_DEPTH)}).`,
    });
    return undefined;
  }
  // Class instances, dates, maps...: returned as-is so the schema rejects them.
  if (!Array.isArray(value) && !isPlainObject(value)) return value;

  seen.add(value);
  let copy: unknown;
  if (Array.isArray(value)) {
    copy = Array.from(value, (item, index) => snapshot(item, [...path, index], issues, seen));
  } else {
    const object: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) {
        issues.push({
          path: formatPath([...path, key]),
          message: `"${key}" is not allowed in config (it could change Object.prototype).`,
        });
        continue;
      }
      object[key] = snapshot(value[key], [...path, key], issues, seen);
    }
    copy = object;
  }
  seen.delete(value);
  return copy;
}

/** Deep copy of plain objects and arrays; other values are returned as-is. */
function clone(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(clone);
  if (isPlainObject(value)) {
    const copy: Record<string, unknown> = {};
    for (const key of Object.keys(value)) copy[key] = clone(value[key]);
    return copy;
  }
  return value;
}

function mergeValues(base: unknown, override: unknown): unknown {
  if (override === undefined) return clone(base);
  if (isPlainObject(base) && isPlainObject(override)) {
    const result: Record<string, unknown> = {};
    for (const key of Object.keys(base)) result[key] = clone(base[key]);
    for (const key of Object.keys(override)) {
      result[key] = mergeValues(base[key], override[key]);
    }
    return result;
  }
  // Arrays, primitives, null and shape changes: the user value wins.
  return clone(override);
}

/**
 * Merges `override` (user config) over `base` (defaults) using the rules
 * above. Throws a WebsecConfigError listing every forbidden key, or if the
 * override is not a plain object.
 */
export function deepMerge(
  base: Record<string, unknown>,
  override: unknown,
): Record<string, unknown> {
  if (override !== undefined && !isPlainObject(override)) {
    throw new WebsecConfigError([
      { path: "", message: "Config must be a plain object, like { cors: { ... } }." },
    ]);
  }
  const issues: ConfigIssue[] = [];
  const safeOverride = snapshot(override, [], issues, new Set());
  if (issues.length > 0) throw new WebsecConfigError(issues);
  return mergeValues(base, safeOverride) as Record<string, unknown>;
}

/**
 * Freezes plain objects and arrays, and everything inside them, so nobody can
 * change them later. Other objects (e.g. a pino logger passed in config) are
 * left alone: they belong to the caller and may need to change.
 */
export function deepFreeze<T>(value: T): T {
  if (Array.isArray(value) || isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
    Object.freeze(value);
  }
  return value;
}
