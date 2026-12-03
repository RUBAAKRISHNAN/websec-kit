import { describe, expect, it } from "vitest";
import { VERSION } from "../src/index";

// Proves the package compiles and the test runner is wired up.
describe("package scaffold", () => {
  it("exports a version string", () => {
    expect(typeof VERSION).toBe("string");
  });
});
