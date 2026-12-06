import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { isUnsafeFileName } from "../src/guardBody";

/*
 * Property-based fuzz tests for isUnsafeFileName: it must never throw, and
 * no generated name that could leave its folder (separators, "..", their
 * full-width and look-alike forms) may ever be called safe.
 */

const separator = fc.constantFrom("/", "\\", "／", "＼", "∕", "⁄", "⧸", ":");

describe("isUnsafeFileName (fuzz)", () => {
  it("never throws on any string", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary" }), (name) => {
        expect(typeof isUnsafeFileName(name)).toBe("boolean");
      }),
      { numRuns: 2000 },
    );
  });

  it("flags every name containing a path separator or ..", () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 10 }),
        fc.oneof(separator, fc.constant("..")),
        fc.string({ maxLength: 10 }),
        (before, danger, after) => {
          expect(isUnsafeFileName(`${before}${danger}${after}`)).toBe(true);
        },
      ),
      { numRuns: 2000 },
    );
  });

  it("flags every name containing a control character", () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 10 }),
        fc.integer({ min: 0, max: 0x1f }),
        fc.string({ maxLength: 10 }),
        (before, code, after) => {
          expect(isUnsafeFileName(`${before}${String.fromCharCode(code)}${after}`)).toBe(true);
        },
      ),
      { numRuns: 1000 },
    );
  });
});
