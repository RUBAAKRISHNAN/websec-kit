import { describe, expect, it } from "vitest";
import { WebsecConfigError } from "../src/index";

describe("WebsecConfigError", () => {
  it("lists every issue in the message with its path", () => {
    const error = new WebsecConfigError([
      { path: "cors.origins[0]", message: "bad origin" },
      { path: "rateLimit.global.limit", message: "must be positive" },
    ]);
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("WebsecConfigError");
    expect(error.issues).toHaveLength(2);
    expect(error.message).toContain("2 problems");
    expect(error.message).toContain("cors.origins[0]: bad origin");
    expect(error.message).toContain("rateLimit.global.limit: must be positive");
  });

  it("uses singular wording for one issue and handles a root path", () => {
    const error = new WebsecConfigError([{ path: "", message: "must be an object" }]);
    expect(error.message).toContain("1 problem)");
    expect(error.message).toContain("(root): must be an object");
  });

  it("keeps issues read-only", () => {
    const error = new WebsecConfigError([{ path: "a", message: "b" }]);
    expect(Object.isFrozen(error.issues)).toBe(true);
  });
});
