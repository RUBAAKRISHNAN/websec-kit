import { describe, expect, it } from "vitest";
import { websec } from "../src/index";
import { testEnv } from "./helpers";

describe("middleware order", () => {
  it("is exactly the documented order", () => {
    const stack = websec({}, { env: testEnv, warn: () => undefined });
    expect(stack.map((fn) => fn.name)).toEqual([
      "requestContext",
      "securityHeaders",
      "corsPolicy",
      "globalRateLimit",
      "jsonBody",
      "urlencodedBody",
      "cookies",
      "prototypeKeyBlocker",
      "parameterPollution",
      "noSqlKeyBlocker",
      "htmlSanitizer",
      "csrfProtection",
    ]);
  });

  it("leaves out disabled sections but keeps the order", () => {
    const stack = websec(
      { cors: { enabled: false }, csrf: { enabled: false }, sanitize: { enabled: false } },
      { env: testEnv, warn: () => undefined },
    );
    expect(stack.map((fn) => fn.name)).toEqual([
      "requestContext",
      "securityHeaders",
      "globalRateLimit",
      "jsonBody",
      "urlencodedBody",
      "cookies",
    ]);
  });
});
