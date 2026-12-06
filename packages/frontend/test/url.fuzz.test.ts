import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { safeLinkProps, safeUrl } from "../src/index";

/*
 * Property-based fuzz tests for safeUrl: random strings, and dangerous
 * schemes disguised with the tricks browsers forgive (case, whitespace,
 * control characters, HTML character references), must never come out as
 * anything but an allowed protocol or "about:blank".
 */

const BASE = "https://app.example/page";
const ALLOWED = new Set(["http:", "https:", "mailto:"]);

/** Characters browsers drop inside a scheme, raw or as HTML references (a space is not one). */
const noise = fc.constantFrom("", "\t", "\n", "\r", "\u0000", "\u001f", "&#x09;", "&Tab;");

/** "javascript:" and friends, with random case and noise between letters. */
const disguisedScheme = fc
  .tuple(
    fc.constantFrom("javascript", "vbscript", "data", "file"),
    fc.array(noise, { minLength: 20, maxLength: 20 }),
    fc.array(fc.boolean(), { minLength: 20, maxLength: 20 }),
    fc.constantFrom(":", "&colon;", "&#58;", "&#x3A;"),
    fc.string({ maxLength: 20 }),
  )
  .map(([scheme, gaps, upper, colon, rest]) => {
    const letters = Array.from(scheme).map((c, i) => (upper[i] === true ? c.toUpperCase() : c));
    return letters.map((c, i) => `${gaps[i] ?? ""}${c}`).join("") + colon + rest;
  });

describe("safeUrl (fuzz)", () => {
  it("never throws, and only returns about:blank or an allowed protocol", () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), fc.webUrl(), disguisedScheme), (input) => {
        const result = safeUrl(input, { base: BASE });
        if (result !== "about:blank") {
          expect(ALLOWED.has(new URL(result, BASE).protocol)).toBe(true);
        }
      }),
      { numRuns: 2000 },
    );
  });

  it("always refuses a disguised script or data scheme", () => {
    fc.assert(
      fc.property(disguisedScheme, (input) => {
        expect(safeUrl(input, { base: BASE })).toBe("about:blank");
        expect(safeLinkProps(input, { base: BASE }).href).toBe("about:blank");
      }),
      { numRuns: 2000 },
    );
  });

  it("keeps ordinary web URLs", () => {
    fc.assert(
      fc.property(fc.webUrl({ validSchemes: ["http", "https"] }), (url) => {
        expect(safeUrl(url, { base: BASE })).toBe(url);
      }),
      { numRuns: 500 },
    );
  });
});
