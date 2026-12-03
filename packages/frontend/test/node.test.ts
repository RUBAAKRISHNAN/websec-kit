import { describe, expect, it } from "vitest";
import { createSafeStorage, getCspNonce, sanitizeHtml, safeUrl } from "../src/index";

/** Server-side rendering: the helpers that claim to work in Node, without any DOM globals. */
describe("in plain Node (no DOM)", () => {
  it("has no window or document", () => {
    expect(typeof (globalThis as { document?: unknown }).document).toBe("undefined");
  });

  it("sanitizes HTML", () => {
    expect(sanitizeHtml('<p>hi<img src=x onerror=alert(1)><a href="javascript:x">a</a></p>')).toBe(
      '<p>hi<a rel="noopener noreferrer">a</a></p>',
    );
  });

  it("checks URLs", () => {
    expect(safeUrl("javascript:alert(1)")).toBe("about:blank");
    expect(safeUrl("/ok")).toBe("/ok");
  });

  it("keeps preferences in memory when there is no localStorage", () => {
    const store = createSafeStorage();
    store.set("theme", "dark");
    expect(store.get("theme")).toBe("dark");
  });

  it("has no nonce", () => {
    expect(getCspNonce()).toBe("");
  });
});
