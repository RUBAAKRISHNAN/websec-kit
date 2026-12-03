import { describe, expect, it } from "vitest";
import { isSameOrigin, safeLinkProps, safeUrl } from "../src/index";

describe("safeUrl", () => {
  it.each([
    ["https://example.com/a?b=1#c", "https://example.com/a?b=1#c"],
    ["http://example.com", "http://example.com"],
    ["mailto:a@b.co", "mailto:a@b.co"],
    ["/relative/path", "/relative/path"],
    ["relative?x=1", "relative?x=1"],
    ["#anchor", "#anchor"],
    ["//cdn.example/x.js", "//cdn.example/x.js"],
    ["  https://example.com  ", "https://example.com"],
    ["https://exa\nmple.com", "https://example.com"],
  ])("allows %j", (input, expected) => {
    expect(safeUrl(input)).toBe(expected);
  });

  it.each([
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    " javascript:alert(1)",
    "\u0000javascript:alert(1)",
    "java\tscript:alert(1)",
    "java\r\nscript:alert(1)",
    "jav\u0001ascript:alert(1)",
    "&#106;avascript:alert(1)",
    "&#x6A;avascript:alert(1)",
    "&#0000106avascript:alert(1)",
    "javascript&colon;alert(1)",
    "java&Tab;script:alert(1)",
    "java&NewLine;script:alert(1)",
    "vbscript:msgbox(1)",
    "data:text/html,<script>alert(1)</script>",
    "data:image/png;base64,AAAA",
    "file:///etc/passwd",
    "tel:+123",
    "blob:https://example.com/uuid",
    "",
    "   ",
    "http://[bad",
  ])("refuses %j", (input) => {
    expect(safeUrl(input)).toBe("about:blank");
  });

  it.each([null, undefined, 42, {}, ["https://x"]])("refuses the non-string %j", (input) => {
    expect(safeUrl(input)).toBe("about:blank");
  });

  it("accepts URL objects", () => {
    expect(safeUrl(new URL("https://example.com/x"))).toBe("https://example.com/x");
  });

  it("can narrow and extend within limits", () => {
    expect(safeUrl("http://example.com", { allowedProtocols: ["https"] })).toBe("about:blank");
    expect(safeUrl("tel:+123", { allowedProtocols: ["tel"] })).toBe("tel:+123");
    expect(safeUrl("javascript:x", { allowedProtocols: ["javascript" as never] })).toBe(
      "about:blank",
    );
  });

  it("resolves relative URLs against a non-http base as refused", () => {
    expect(safeUrl("/x", { base: "about:blank" })).toBe("about:blank");
  });
});

describe("safeLinkProps", () => {
  it("always sets rel and only sets target when asked", () => {
    expect(safeLinkProps("https://x.example")).toEqual({
      href: "https://x.example",
      rel: "noopener noreferrer",
    });
    expect(safeLinkProps("javascript:alert(1)", { newTab: true })).toEqual({
      href: "about:blank",
      rel: "noopener noreferrer",
      target: "_blank",
    });
  });
});

describe("isSameOrigin", () => {
  const base = "https://app.example/page";
  it.each([
    ["/api", true],
    ["https://app.example/x", true],
    ["https://app.example:443/x", true],
    ["https://api.example/x", false],
    ["http://app.example/x", false],
    ["//evil.example/x", false],
    ["https://app.example.evil.example/", false],
    ["https://app.example@evil.example/", false],
  ])("%s -> %s", (url, expected) => {
    expect(isSameOrigin(url, base)).toBe(expected);
  });

  it("is false for bad input", () => {
    expect(isSameOrigin(42, base)).toBe(false);
    expect(isSameOrigin("http://[bad", base)).toBe(false);
    expect(isSameOrigin(new URL("https://app.example/y"), base)).toBe(true);
  });

  it("uses http://localhost/ outside a browser", () => {
    expect(isSameOrigin("/x")).toBe(true);
  });
});
