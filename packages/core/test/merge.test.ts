import { describe, expect, it } from "vitest";
import { deepFreeze, deepMerge, WebsecConfigError } from "../src/index";
import { catchConfigError } from "./helpers";

describe("deepMerge", () => {
  it("merges nested plain objects", () => {
    const result = deepMerge({ a: { b: 1, c: 2 }, d: 3 }, { a: { b: 10 } });
    expect(result).toEqual({ a: { b: 10, c: 2 }, d: 3 });
  });

  it("replaces arrays instead of merging them", () => {
    const result = deepMerge({ list: ["a", "b"] }, { list: ["c"] });
    expect(result).toEqual({ list: ["c"] });
  });

  it("lets an empty array remove every default item", () => {
    expect(deepMerge({ list: ["a"] }, { list: [] })).toEqual({ list: [] });
  });

  it("ignores undefined so it never overrides a default", () => {
    const result = deepMerge(
      { a: 1, nested: { b: 2 } },
      { a: undefined, nested: { b: undefined } },
    );
    expect(result).toEqual({ a: 1, nested: { b: 2 } });
  });

  it("treats null as a real value", () => {
    expect(deepMerge({ a: { b: 1 } }, { a: null })).toEqual({ a: null });
  });

  it("lets a user value replace a default of a different shape", () => {
    expect(deepMerge({ a: [1] }, { a: { x: 1 } })).toEqual({ a: { x: 1 } });
    expect(deepMerge({ a: { x: 1 } }, { a: 5 })).toEqual({ a: 5 });
  });

  it("returns the base unchanged (as a copy) when override is undefined", () => {
    const base = { a: { b: [1] } };
    const result = deepMerge(base, undefined);
    expect(result).toEqual(base);
    expect(result).not.toBe(base);
  });

  it("never mutates either input, including nested arrays", () => {
    const base = { a: { b: 1 }, list: [1, 2] };
    const override = { a: { c: 2 }, list: [3] };
    const baseCopy = structuredClone(base);
    const overrideCopy = structuredClone(override);
    const result = deepMerge(base, override) as { list: number[] };
    result.list.push(99);
    expect(base).toEqual(baseCopy);
    expect(override).toEqual(overrideCopy);
  });

  it("rejects a __proto__ key (prototype pollution) and leaves Object.prototype clean", () => {
    const payload: unknown = JSON.parse('{"__proto__": {"admin": true}}');
    const error = catchConfigError(() => deepMerge({}, payload));
    expect(error.issues[0]?.path).toBe("__proto__");
    expect(({} as Record<string, unknown>)["admin"]).toBeUndefined();
  });

  it("rejects nested constructor.prototype payloads", () => {
    const payload: unknown = JSON.parse(
      '{"cors": {"constructor": {"prototype": {"polluted": 1}}}}',
    );
    const error = catchConfigError(() => deepMerge({ cors: {} }, payload));
    expect(error.issues.map((i) => i.path)).toContain("cors.constructor");
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("reports every dangerous key, including inside arrays", () => {
    const payload: unknown = JSON.parse(
      '{"a": {"prototype": 1}, "list": [{"__proto__": {"x": 1}}]}',
    );
    const error = catchConfigError(() => deepMerge({}, payload));
    expect(error.issues.map((i) => i.path)).toEqual(["a.prototype", "list[0].__proto__"]);
  });

  it("throws a WebsecConfigError when the override is not an object", () => {
    expect(() => deepMerge({}, 5)).toThrow(WebsecConfigError);
    expect(() => deepMerge({}, [1])).toThrow(WebsecConfigError);
  });
});

describe("deepFreeze", () => {
  it("freezes nested objects and arrays", () => {
    const value = deepFreeze({ a: { b: [1, { c: 2 }] } });
    expect(Object.isFrozen(value)).toBe(true);
    expect(Object.isFrozen(value.a)).toBe(true);
    expect(Object.isFrozen(value.a.b)).toBe(true);
    expect(Object.isFrozen(value.a.b[1])).toBe(true);
  });
});
