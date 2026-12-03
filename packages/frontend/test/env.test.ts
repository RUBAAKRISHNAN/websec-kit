import { describe, expect, it } from "vitest";
import { domWindow as browserWindow } from "../src/env/window.browser";
import { domWindow as nodeWindow } from "../src/env/window";

// Runs in plain Node (no DOM), the case each build has to handle.
describe("DOM window per build", () => {
  it("browser build: no page window means no DOM (sanitizing is then refused)", () => {
    expect(browserWindow()).toBeUndefined();
  });

  it("node build: one private jsdom window, created on first use and reused", () => {
    const first = nodeWindow();
    expect(first?.document).toBeDefined();
    expect(nodeWindow()).toBe(first);
    expect((globalThis as { window?: unknown }).window).toBeUndefined();
  });
});
