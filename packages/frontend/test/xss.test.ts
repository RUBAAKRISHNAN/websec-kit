// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { BLANK_URL, safeUrl, sanitizeHtml, type SanitizeProfile } from "../src/index";

/*
 * A broad list of known XSS payload shapes (OWASP cheat sheet, PortSwigger
 * XSS cheat sheet, DOMPurify's own mutation-XSS reports). Each output is
 * parsed again in jsdom and checked for anything executable.
 */
export const PAYLOADS: string[] = [
  // script tags
  "<script>alert(1)</script>",
  "<SCRIPT SRC=//evil.example/x.js></SCRIPT>",
  "<scr<script>ipt>alert(1)</scr</script>ipt>",
  '<script\x20type="text/javascript">alert(1)</script>',
  "<<script>alert(1);//<</script>",
  // event handlers
  "<img src=x onerror=alert(1)>",
  "<IMG SRC=x ONERROR=alert(1)>",
  '<img src="x" onerror="alert(1)"/>',
  "<body onload=alert(1)>",
  "<div onmouseover=alert(1)>hover</div>",
  "<p onclick='alert(1)'>x</p>",
  "<details open ontoggle=alert(1)>",
  "<video><source onerror=alert(1)></video>",
  "<input autofocus onfocus=alert(1)>",
  "<marquee onstart=alert(1)>",
  "<a href=x onfocusin=alert(1) autofocus tabindex=1>x</a>",
  // javascript: URLs, with whitespace, control chars, entities and case
  '<a href="javascript:alert(1)">x</a>',
  '<a href="JaVaScRiPt:alert(1)">x</a>',
  '<a href=" javascript:alert(1)">x</a>',
  '<a href="java\tscript:alert(1)">x</a>',
  '<a href="java\nscript:alert(1)">x</a>',
  '<a href="java&#x09;script:alert(1)">x</a>',
  '<a href="&#106;avascript:alert(1)">x</a>',
  '<a href="&#x6A;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;:alert(1)">x</a>',
  '<a href="javascript&colon;alert(1)">x</a>',
  '<a href="&#0000106&#0000097vascript:alert(1)">x</a>',
  '<a href="\x01javascript:alert(1)">x</a>',
  '<a href="vbscript:msgbox(1)">x</a>',
  '<a href="livescript:alert(1)">x</a>',
  '<a href="jav&#x0A;ascript:alert(1)">x</a>',
  '<a href="javascript://%0aalert(1)">x</a>',
  "<a href=javascript:alert(1)>x</a>",
  // data: URLs
  '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>',
  '<a href="data:text/html,<script>alert(1)</script>">x</a>',
  '<img src="data:image/svg+xml;base64,PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+">',
  '<a href="DATA:text/html,x">x</a>',
  // images and srcset
  '<img srcset="javascript:alert(1) 1x">',
  '<img src="x" srcset="x 1x, javascript:alert(1) 2x">',
  '<img src="javascript:alert(1)">',
  '<img dynsrc="javascript:alert(1)">',
  '<img lowsrc="javascript:alert(1)">',
  // SVG vectors
  "<svg onload=alert(1)>",
  "<svg><script>alert(1)</script></svg>",
  '<svg><a xlink:href="javascript:alert(1)"><text x=20 y=20>x</text></a></svg>',
  "<svg><animate onbegin=alert(1) attributeName=x dur=1s>",
  '<svg><set attributeName="href" to="javascript:alert(1)"/></svg>',
  "<svg><foreignObject><img src=x onerror=alert(1)></foreignObject></svg>",
  '<svg><use href="data:image/svg+xml,<svg id=x><script>alert(1)</script></svg>#x"/></svg>',
  // MathML
  "<math><mtext><table><mglyph><style><img src=x onerror=alert(1)></style></mglyph></table></mtext></math>",
  '<math><a xlink:href="javascript:alert(1)">x</a></math>',
  '<math><maction actiontype="statusline" xlink:href="javascript:alert(1)">x</maction></math>',
  '<math><mi xlink:href="data:x,<script>alert(1)</script>">x</mi></math>',
  // style and CSS tricks
  "<style>body{background:url(javascript:alert(1))}</style>",
  '<div style="background:url(javascript:alert(1))">x</div>',
  '<div style="width:expression(alert(1))">x</div>',
  '<p style="behavior:url(x.htc)">x</p>',
  "<style>@import 'http://evil.example/x.css';</style>",
  '<link rel="stylesheet" href="http://evil.example/x.css">',
  // base, form, meta, frames, plugins
  '<base href="http://evil.example/">',
  '<form action="javascript:alert(1)"><button>x</button></form>',
  '<form><button formaction="javascript:alert(1)">x</button></form>',
  '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">',
  '<iframe src="javascript:alert(1)"></iframe>',
  '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
  '<object data="javascript:alert(1)"></object>',
  '<embed src="javascript:alert(1)">',
  '<frameset><frame src="javascript:alert(1)"></frameset>',
  '<isindex action="javascript:alert(1)" type=submit>',
  // mutation XSS (parser round-trip differences)
  '<noscript><p title="</noscript><img src=x onerror=alert(1)>">',
  '<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">',
  "<svg><style><img src=x onerror=alert(1)></style></svg>",
  '<math><mtext><table><mglyph><svg><mtext><textarea><path id="</textarea><img onerror=alert(1) src=1>"></path></textarea></mtext></svg></mglyph></table></mtext></math>',
  "<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>",
  "<template><script>alert(1)</script></template>",
  '<xmp><p title="</xmp><img src=x onerror=alert(1)>">',
  '<noembed><img title="</noembed><img src onerror=alert(1)>"></noembed>',
  '<a href="" title="<img src=x onerror=alert(1)>">x</a>',
  '<div><a href="https://ok.example" id="__proto__">x</a></div>',
  // DOM clobbering and names
  '<img name="getElementById" src="https://x.example/a.png">',
  '<form id="document"><input name="cookie"></form>',
  // unusual attributes and namespaces
  '<a href="https://ok.example" target="_top">x</a>',
  '<p data-bind="html: alert(1)">x</p>',
  '<a href="https://ok.example" ping="https://evil.example/track">x</a>',
  '<div xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></div>',
  "<img src=x:alert(alt) onerror=eval(src) alt=0>",
  '<iframe/src="data:text/html,<svg onload=alert(1)>">',
  '<a href="https://ok.example"onclick="alert(1)">x</a>',
];

const FORBIDDEN_ELEMENTS =
  "script, iframe, frame, frameset, object, embed, base, form, input, button, style, link, meta, svg, math, template, noscript";

/** Parses sanitized HTML and lists anything that could run script. */
export function executableParts(html: string): string[] {
  const doc = new DOMParser().parseFromString(`<!DOCTYPE html><body>${html}</body>`, "text/html");
  const problems: string[] = [];
  for (const el of Array.from(doc.querySelectorAll(FORBIDDEN_ELEMENTS))) {
    problems.push(`element <${el.tagName.toLowerCase()}>`);
  }
  for (const el of Array.from(doc.body.querySelectorAll("*"))) {
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      if (name.startsWith("on")) problems.push(`event attribute ${name}`);
      if (
        ["style", "srcset", "srcdoc", "formaction", "action", "xlink:href", "ping"].includes(name)
      ) {
        problems.push(`attribute ${name}`);
      }
      if (["href", "src", "data", "dynsrc", "lowsrc", "background", "cite"].includes(name)) {
        if (safeUrl(attr.value) === BLANK_URL) problems.push(`dangerous ${name}=${attr.value}`);
      }
    }
    if (
      el.tagName === "A" &&
      el.hasAttribute("href") &&
      el.getAttribute("rel") !== "noopener noreferrer"
    ) {
      problems.push("link without rel=noopener noreferrer");
    }
  }
  return problems;
}

const profiles: SanitizeProfile[] = ["text", "basic", "rich"];

describe.each(profiles)("XSS corpus, %s profile", (profile) => {
  it.each(PAYLOADS)("leaves nothing executable: %s", (payload) => {
    const once = sanitizeHtml(payload, { profile });
    expect(executableParts(once)).toEqual([]);
    // Idempotent: a second pass changes nothing (no mutation on re-parse).
    expect(sanitizeHtml(once, { profile })).toBe(once);
  });
});

describe("XSS corpus with the widest options a caller can ask for", () => {
  it.each(PAYLOADS)("still leaves nothing executable: %s", (payload) => {
    const out = sanitizeHtml(payload, {
      profile: "rich",
      allowedTags: ["script", "iframe", "svg", "math", "style", "form", "a", "img", "p", "details"],
      allowedAttributes: [
        "onclick",
        "onerror",
        "style",
        "href",
        "src",
        "srcset",
        "id",
        "name",
        "open",
      ],
      allowedLinkProtocols: [
        "http",
        "https",
        "mailto",
        "tel",
        "javascript" as never,
        "data" as never,
      ],
    });
    expect(executableParts(out)).toEqual([]);
  });
});
