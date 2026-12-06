import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { deepMerge, WebsecConfigError } from "../src/index";

/*
 * Property-based fuzz tests for deepMerge: fast-check generates thousands of
 * random config objects (shrinking any failure to the smallest example) and
 * checks the merge rules hold for all of them, not only the hand-picked
 * cases in merge.test.ts.
 */

const FORBIDDEN = ["__proto__", "constructor", "prototype"] as const;

/** JSON-shaped config, as it would arrive from a file or env parsing, with no forbidden key at any depth. */
const jsonObject = fc
  .dictionary(fc.string({ maxLength: 8 }), fc.jsonValue({ maxDepth: 4 }), { maxKeys: 6 })
  .filter((value) => !/"(?:__proto__|constructor|prototype)":/.test(JSON.stringify(value)));

describe("deepMerge (fuzz)", () => {
  it("never mutates its inputs and never touches Object.prototype", () => {
    fc.assert(
      fc.property(jsonObject, jsonObject, (base, override) => {
        const baseBefore = JSON.stringify(base);
        const overrideBefore = JSON.stringify(override);
        const protoKeys = Object.getOwnPropertyNames(Object.prototype).length;
        deepMerge(base, override);
        expect(JSON.stringify(base)).toBe(baseBefore);
        expect(JSON.stringify(override)).toBe(overrideBefore);
        expect(Object.getOwnPropertyNames(Object.prototype)).toHaveLength(protoKeys);
      }),
      { numRuns: 500 },
    );
  });

  it("keeps every override value that is not undefined", () => {
    fc.assert(
      fc.property(jsonObject, jsonObject, (base, override) => {
        const result = deepMerge(base, override);
        for (const [key, value] of Object.entries(override)) {
          const isObject = typeof value === "object" && value !== null && !Array.isArray(value);
          if (!isObject) expect(result[key]).toEqual(value);
        }
      }),
      { numRuns: 500 },
    );
  });

  it("rejects a forbidden key at any depth, as parsed from JSON", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...FORBIDDEN),
        fc.array(fc.string({ minLength: 1, maxLength: 6 }), { maxLength: 4 }),
        fc.jsonValue({ maxDepth: 2 }),
        (forbidden, path, payload) => {
          // Build {"a":{"b":{"__proto__": payload}}} as text, then parse it:
          // JSON.parse creates a real own "__proto__" key, the dangerous case.
          let text = `{${JSON.stringify(forbidden)}:${JSON.stringify(payload)}}`;
          for (const key of [...path].reverse()) text = `{${JSON.stringify(key)}:${text}}`;
          const override: unknown = JSON.parse(text);
          expect(() => deepMerge({}, override)).toThrow(WebsecConfigError);
          expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
        },
      ),
      { numRuns: 300 },
    );
  });
});
