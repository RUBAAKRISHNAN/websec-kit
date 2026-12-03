// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

const load = () => import("../src/index");

describe("sanitizeHtml keeps normal content", () => {
  it.each([
    ["plain text", "Hello, world", "Hello, world"],
    ["entities", "Tom &amp; Jerry &lt;3", "Tom &amp; Jerry &lt;3"],
    ["unicode and emoji", "Grüße — 你好 👋🏽", "Grüße — 你好 👋🏽"],
    ["formatting", "<p><b>bold</b> and <em>em</em></p>", "<p><b>bold</b> and <em>em</em></p>"],
    ["lists", "<ul><li>one</li><li>two</li></ul>", "<ul><li>one</li><li>two</li></ul>"],
    [
      "a safe link",
      '<a href="https://example.com/a?b=1">x</a>',
      '<a href="https://example.com/a?b=1" rel="noopener noreferrer">x</a>',
    ],
    ["a relative link", '<a href="/docs">d</a>', '<a href="/docs" rel="noopener noreferrer">d</a>'],
    [
      "mailto",
      '<a href="mailto:a@b.co">m</a>',
      '<a href="mailto:a@b.co" rel="noopener noreferrer">m</a>',
    ],
  ])("%s", async (_label, input, expected) => {
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml(input)).toBe(expected);
  });

  it("keeps target=_blank and adds rel, but drops other targets", async () => {
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml('<a href="https://x.example" target="_blank">x</a>')).toBe(
      '<a href="https://x.example" target="_blank" rel="noopener noreferrer">x</a>',
    );
    expect(sanitizeHtml('<a href="https://x.example" target="_top">x</a>')).toBe(
      '<a href="https://x.example" rel="noopener noreferrer">x</a>',
    );
  });
});

describe("sanitizeHtml profiles and options", () => {
  it("text profile keeps only text, escaped", async () => {
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml("<b>Hi</b> <i>there</i> 1 < 2", { profile: "text" })).toBe(
      "Hi there 1 &lt; 2",
    );
  });

  it("basic profile has no images or headings; rich has them", async () => {
    const { sanitizeHtml } = await load();
    const html = '<h1>T</h1><img src="https://x.example/a.png" alt="a">';
    expect(sanitizeHtml(html)).toBe("T");
    expect(sanitizeHtml(html, { profile: "rich" })).toBe(
      '<h1>T</h1><img src="https://x.example/a.png" alt="a">',
    );
  });

  it("rich images may only load over http(s)", async () => {
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml('<img src="data:image/png;base64,AAAA">', { profile: "rich" })).toBe(
      "<img>",
    );
  });

  it("can narrow the tag and protocol lists", async () => {
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml("<b>b</b><i>i</i>", { allowedTags: ["b"] })).toBe("<b>b</b>i");
    expect(sanitizeHtml('<a href="mailto:a@b.co">m</a>', { allowedLinkProtocols: ["https"] })).toBe(
      '<a rel="noopener noreferrer">m</a>',
    );
    expect(sanitizeHtml('<a href="tel:+123">t</a>', { allowedLinkProtocols: ["tel"] })).toBe(
      '<a href="tel:+123" rel="noopener noreferrer">t</a>',
    );
  });

  it("ignores requests for forbidden tags, attributes and protocols", async () => {
    const { sanitizeHtml } = await load();
    const out = sanitizeHtml(
      '<script>x</script><iframe></iframe><b onclick="x" style="color:red">b</b><a href="javascript:x">a</a>',
      {
        allowedTags: ["script", "iframe", "object", "embed", "b", "a"],
        allowedAttributes: ["onclick", "style", "href"],
        allowedLinkProtocols: ["javascript" as never],
      },
    );
    expect(out).toBe('<b>b</b><a rel="noopener noreferrer">a</a>');
  });

  it.each([null, undefined, 42, {}, [], ""])("returns an empty string for %s", async (input) => {
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml(input)).toBe("");
  });

  it("ignores setConfig() and hooks on the page's shared DOMPurify instance", async () => {
    // Before the fix the sanitizer used the one shared instance, so another
    // library on the page could widen it. Now it has its own instance.
    const shared = (await import("dompurify")).default;
    shared.setConfig({ ADD_TAGS: ["script"], ADD_ATTR: ["onerror"] });
    shared.addHook("uponSanitizeAttribute", (_node, data) => {
      data.forceKeepAttr = true;
    });
    try {
      const { sanitizeHtml } = await load();
      expect(
        sanitizeHtml('<img src="https://x.example/a.png" onerror="alert(1)"><script>x</script>', {
          profile: "rich",
        }),
      ).toBe('<img src="https://x.example/a.png">');
      // ...and our link hook never leaks into the shared instance.
      expect(shared.sanitize('<a href="https://x.example">x</a>')).toBe(
        '<a href="https://x.example">x</a>',
      );
    } finally {
      shared.clearConfig();
      shared.removeAllHooks();
    }
  });

  it("returns an empty string if DOMPurify itself fails", async () => {
    vi.doMock("dompurify", () => ({
      default: () => ({
        isSupported: true,
        addHook: () => undefined,
        removeHook: () => undefined,
        sanitize: () => {
          throw new Error("boom");
        },
      }),
    }));
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml("<b>x</b>")).toBe("");
    vi.doUnmock("dompurify");
  });

  it('refuses (returns "") instead of passing input through when DOMPurify is unsupported', async () => {
    // DOMPurify returns its input UNCHANGED when it has no usable DOM.
    vi.doMock("dompurify", () => ({
      default: () => ({ isSupported: false, sanitize: (dirty: string) => dirty }),
    }));
    const { sanitizeHtml } = await load();
    expect(sanitizeHtml("<img src=x onerror=alert(1)>")).toBe("");
    vi.doUnmock("dompurify");
  });

  it("does not throw on bad options from untyped callers", async () => {
    const { sanitizeHtml } = await load();
    const input = '<b>b</b><a href="https://x.example">a</a>';
    expect(sanitizeHtml(input, null)).toBe(
      '<b>b</b><a href="https://x.example" rel="noopener noreferrer">a</a>',
    );
    // An unknown profile (including inherited names) falls back to the strictest one.
    expect(sanitizeHtml(input, { profile: "everything" as never })).toBe("ba");
    expect(sanitizeHtml(input, { profile: "toString" as never })).toBe("ba");
    expect(sanitizeHtml(input, { profile: "__proto__" as never })).toBe("ba");
    // Lists that aren't arrays are ignored; non-string items are dropped.
    expect(sanitizeHtml(input, { allowedTags: "b" as never })).toBe(
      '<b>b</b><a href="https://x.example" rel="noopener noreferrer">a</a>',
    );
    expect(sanitizeHtml(input, { allowedTags: [1, null, "b"] as never })).toBe("<b>b</b>a");
    expect(sanitizeHtml(input, { allowedLinkProtocols: "javascript" as never })).toContain(
      'href="https://x.example"',
    );
  });
});

describe("Trusted Types", () => {
  /** A fake trustedTypes that only allows the names listed (like a CSP `trusted-types` list). */
  const stubTrustedTypes = (allowed?: readonly string[]) => {
    const created: string[] = [];
    const wrapped: string[] = [];
    vi.stubGlobal("trustedTypes", {
      createPolicy: (
        name: string,
        rules: { createHTML: (s: string) => string; createScriptURL?: (s: string) => string },
      ) => {
        if (allowed !== undefined && !allowed.includes(name)) {
          throw new TypeError(`Policy "${name}" disallowed by CSP`);
        }
        created.push(name);
        return {
          name,
          createHTML: (s: string) => {
            wrapped.push(`${name}:${s}`);
            return { trusted: rules.createHTML(s), toString: () => rules.createHTML(s) };
          },
          createScriptURL: (s: string) => rules.createScriptURL?.(s) ?? s,
        };
      },
    });
    return Object.defineProperty(created, "wrapped", { value: wrapped }) as string[] & {
      wrapped: string[];
    };
  };

  it("sanitizeToTrustedHTML returns a string without Trusted Types", async () => {
    const { sanitizeToTrustedHTML } = await load();
    expect(sanitizeToTrustedHTML("<b onclick=x>b</b>")).toBe("<b>b</b>");
  });

  it("sanitizeToTrustedHTML returns TrustedHTML when supported, creating one policy", async () => {
    const created = stubTrustedTypes();
    const { sanitizeToTrustedHTML } = await load();
    const value = sanitizeToTrustedHTML("<img src=x onerror=alert(1)>ok");
    expect(String(value)).toBe("ok");
    sanitizeToTrustedHTML("again");
    expect(created).toEqual(["websec-sanitize"]);
  });

  it("createTrustedTypesPolicy sanitizes, is reused by name, and is null when unsupported", async () => {
    const { createTrustedTypesPolicy: unsupported } = await load();
    expect(unsupported()).toBeNull();
    vi.resetModules();
    const created = stubTrustedTypes();
    const { createTrustedTypesPolicy } = await load();
    const policy = createTrustedTypesPolicy();
    expect(policy?.name).toBe("websec");
    expect(String(policy?.createHTML("<script>x</script><b>y</b>"))).toBe("<b>y</b>");
    expect(createTrustedTypesPolicy()).toBe(policy);
    expect(
      String(createTrustedTypesPolicy("plain", { profile: "text" })?.createHTML("<b>t</b>")),
    ).toBe("t");
    expect(created).toEqual(["websec", "websec-sanitize", "plain"]);
  });

  it("sanitizes under a CSP that only allows the documented policy names", async () => {
    // trusted-types websec websec-sanitize: DOMPurify's own "dompurify"
    // policy would be refused, so it must parse through ours.
    const created = stubTrustedTypes(["websec", "websec-sanitize"]);
    const { sanitizeHtml, createTrustedTypesPolicy } = await load();
    expect(sanitizeHtml("<b onclick=x>b</b>")).toBe("<b>b</b>");
    expect(String(createTrustedTypesPolicy()?.createHTML("<i>i</i><script>x</script>"))).toBe(
      "<i>i</i>",
    );
    expect(created).toEqual(["websec-sanitize", "websec"]);
    expect(created.wrapped).toContain("websec-sanitize:<b onclick=x>b</b>");
  });

  it("createTrustedTypesPolicy refuses the same name with different options", async () => {
    stubTrustedTypes();
    const { createTrustedTypesPolicy } = await load();
    const options = { profile: "text" as const };
    const policy = createTrustedTypesPolicy("p", options);
    expect(createTrustedTypesPolicy("p", { profile: "text" })).toBe(policy);
    expect(() => createTrustedTypesPolicy("p", { profile: "rich" })).toThrow(/different options/);
    // Changing the caller's object later doesn't change the policy.
    (options as { profile: string }).profile = "rich";
    expect(String(policy?.createHTML("<b>t</b>"))).toBe("t");
  });

  it("returns null / a string when the browser refuses to create a policy", async () => {
    vi.stubGlobal("trustedTypes", {
      createPolicy: () => {
        throw new TypeError("Refused by CSP trusted-types");
      },
    });
    const { createTrustedTypesPolicy, sanitizeToTrustedHTML } = await load();
    expect(createTrustedTypesPolicy("blocked")).toBeNull();
    expect(sanitizeToTrustedHTML("<b onclick=x>b</b>")).toBe("<b>b</b>");
  });
});
