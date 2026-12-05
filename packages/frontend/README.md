# @websec-kit/frontend

> Status: early development (0.x): the API may change before 1.0.

## Install

```sh
npm install @websec-kit/frontend
```

Browser-side helpers that pair with [`websec-kit`](https://github.com/RUBAAKRISHNAN/websec-kit/blob/main/packages/express/README.md):

| Helper                                        | What it does                                                                                         |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `sanitizeHtml(html, options?)`                | Makes user-supplied HTML safe to render (DOMPurify with a strict allowlist).                         |
| `sanitizeToTrustedHTML(html, options?)`       | Same, as a Trusted Types `TrustedHTML` where the browser supports it.                                |
| `safeUrl(url)`, `safeLinkProps(url)`          | Links that can't run script (`javascript:`, `data:`...) and always have `rel="noopener noreferrer"`. |
| `isSameOrigin(url)`                           | Is this URL on our own origin?                                                                       |
| `createSecureFetch(options)`, `secureFetch`   | `fetch` with websec-kit's CSRF token, cookie rules and a timeout.                                    |
| `safeStorage`, `createSafeStorage(kind)`      | localStorage for preferences, which refuses token-like keys.                                         |
| `getCspNonce()`, `createTrustedTypesPolicy()` | CSP nonce and Trusted Types helpers.                                                                 |

## In short

- **What it is:** browser helpers that pair with `websec-kit`: HTML
  sanitizing, a CSRF-aware `fetch`, safe links and storage.
- **Install:** `npm install @websec-kit/frontend`
- **Use:**

```js
import { sanitizeHtml, secureFetch } from "@websec-kit/frontend";
element.innerHTML = sanitizeHtml(userHtml);
await secureFetch("/api/notes", { method: "POST", body: JSON.stringify(note) });
```

Full documentation: the [project README](https://github.com/RUBAAKRISHNAN/websec-kit#readme).

Works in current browsers. `sanitizeHtml`, `safeUrl`, `safeLinkProps`,
`isSameOrigin` and `createSafeStorage` (memory only) also work in Node for
server-side rendering. ESM and CommonJS builds, full TypeScript types.

These helpers reduce common risks; they don't make a page "XSS-proof".
Your framework's normal text escaping, the server's CSP and keeping secrets
out of JavaScript still matter most.

## Runnable example (Node, server-side rendering)

Save as `example.mjs` and run `node example.mjs`:

<!-- readme-example: start -->

```js
import { sanitizeHtml, safeLinkProps, safeUrl } from "@websec-kit/frontend";

const comment =
  '<p>Nice post!<img src=x onerror="alert(1)"><a href="javascript:alert(1)">click</a></p>';
console.log(sanitizeHtml(comment));
// <p>Nice post!<a rel="noopener noreferrer">click</a></p>

console.log(safeUrl(" JaVaScRiPt:alert(1)")); // about:blank
console.log(safeUrl("https://example.com/docs")); // https://example.com/docs
console.log(safeLinkProps("https://example.com", { newTab: true }));
// { href: 'https://example.com', rel: 'noopener noreferrer', target: '_blank' }
```

<!-- readme-example: end -->

This example is run by the test suite (`test/readme.test.ts`) and its output
is compared with the comments above.

## Sanitizing HTML

```js
import { sanitizeHtml } from "@websec-kit/frontend";

element.innerHTML = sanitizeHtml(userHtml); // basic profile
sanitizeHtml(userHtml, { profile: "text" }); // no tags at all
sanitizeHtml(userHtml, { profile: "rich" }); // + headings, images (http/https only), tables
sanitizeHtml(userHtml, { allowedTags: ["b", "i", "a"], allowedLinkProtocols: ["https"] });
```

- **Profiles.** `text` keeps only text. `basic` (default) allows `b i em
strong u s p br ul ol li a blockquote code pre`. `rich` adds `h1`–`h6`,
  `hr`, `img`, `span`, `sub`, `sup`, `del`, `ins`, `mark`, `small` and
  tables.
- **Options can't go past the limits.** `allowedTags` and
  `allowedAttributes` replace the profile's lists, but only tags and
  attributes from the documented maximum are honoured. `script`, `iframe`,
  `object`, `embed`, `style`, forms, `svg`, `math`, `on*` handlers, `style`,
  `srcset`, `id` and `name` are never allowed, whatever you pass.
- **Links.** Only `http:`, `https:` and `mailto:` by default (`tel:` can be
  added). `javascript:`, `data:` and `vbscript:` are removed, including
  forms hidden with whitespace, control characters, entities or mixed case.
  Every link gets `rel="noopener noreferrer"`; `target` is kept only if it is
  `_blank`.
- **Never throws.** `null`, `undefined` and non-strings give `""`. Bad
  options from untyped code are ignored (an unknown `profile` means
  `"text"`, the strictest), and if there is no usable DOM (a web worker) it
  returns `""` rather than the unsanitized input.
- **Its own DOMPurify instance.** `DOMPurify.setConfig()` or
  `DOMPurify.addHook()` called by other code on the page changes the shared
  DOMPurify instance, not ours, so nothing can widen what this sanitizer
  allows.

**Bundle size.** The package's own code is about 5 KB gzipped. DOMPurify
adds about 23 KB gzipped in browsers. The package has two builds, picked by
the `node` export condition: browsers and bundlers get `dist/browser.js`,
which uses the page's `window` and never imports `jsdom`; Node (SSR, tests)
gets `dist/index.js`, which creates a private jsdom window the first time
you sanitize, never on import.

## Safe links

```js
import { safeLinkProps, safeUrl } from "@websec-kit/frontend";

link.href = safeUrl(userUrl); // "about:blank" if not http(s)/mailto
```

`safeUrl` cleans the URL the way the browser does (tabs and newlines inside,
spaces and control characters at the ends), also checks the entity-decoded
form, and returns `about:blank` for any protocol not on the list. Relative
and protocol-relative URLs are allowed (they use the page's protocol).

## secureFetch

```js
import { createSecureFetch } from "@websec-kit/frontend";

const api = createSecureFetch({
  csrfEndpoint: "/csrf-token", // the route you mounted with security.csrfRoute()
  csrfHeaderName: "x-csrf-token", // must match the server's csrf.headerName
  allowedOrigins: ["https://api.example.com"], // other origins that may get cookies
  timeoutMs: 30_000,
});

await api("/profile", {
  method: "POST",
  body: JSON.stringify(data),
  headers: { "content-type": "application/json" },
});
```

- POST, PUT, PATCH and DELETE (any method but GET, HEAD and OPTIONS) send
  the CSRF token in a header. It is fetched once, cached, and never put in a
  URL or logged. The token is only sent to the origin of `csrfEndpoint`
  (never to other `allowedOrigins`), and `csrfEndpoint` itself must be this
  page's origin or in `allowedOrigins`.
- While the token is attached, redirects are refused (`redirect: "error"`),
  so a redirect can't carry the header somewhere else. If you pass
  `redirect: "manual"`, that is kept and you handle the redirect.
- Cookies go only to this page's origin and `allowedOrigins`. Any other
  absolute URL is refused with `SecureFetchError` **before** a request is
  made.
- If the server answers `403 CSRF_INVALID`, a fresh token is fetched and the
  request is retried once (not for one-shot stream bodies).
- Every request is aborted after `timeoutMs`; your own `signal` still works.
  The timeout covers the request until the response headers arrive; reading
  a large body after that is not limited.

## Keep tokens out of localStorage

Anything in `localStorage` or `sessionStorage` can be read by any script on
the page: an XSS bug, a browser extension or a compromised npm package can
copy a token from there in one line. A session cookie set by the server
with `HttpOnly` can't be read by JavaScript at all, and websec-kit sets
cookies that way by default.

`safeStorage` is for preferences only. It refuses keys containing `token`,
`jwt`, `secret`, `password`, `auth`, `session` or `bearer`, and values that
look like a JWT, and tells you to use httpOnly cookies. Keys and values must
be strings. That is a safety net, not a guarantee (an opaque random token
stored under the key `"x"` isn't detected). When storage is blocked (private mode,
some iframes), it falls back to memory for the current page.

## CSP nonce

On the server, `security.cspNonce()` puts a fresh nonce in
`res.locals.nonce`. Render it into the page:

```html
<meta name="csp-nonce" content="<%= nonce %>" />
<!-- or: <html data-csp-nonce="<%= nonce %>"> -->
```

In the browser, scripts and styles you create at runtime need it:

```js
import { getCspNonce } from "@websec-kit/frontend";

const script = document.createElement("script");
script.nonce = getCspNonce();
```

## Trusted Types

Trusted Types makes the browser refuse plain strings in `innerHTML` and
similar sinks, so every HTML insertion must go through a policy. Turn it on
in the websec-kit config:

```js
websec({
  headers: {
    contentSecurityPolicy: {
      directives: {
        requireTrustedTypesFor: ["'script'"],
        trustedTypes: ["websec", "websec-sanitize"],
      },
    },
  },
});
```

`websec` is the policy `createTrustedTypesPolicy()` creates for you.
`websec-sanitize` is the package's private pass-through policy: DOMPurify
needs one just to parse HTML under Trusted Types, and
`sanitizeToTrustedHTML()` uses it to wrap HTML that is already sanitized.
It is never exported, so your code can't push raw strings through it.

Then:

```js
import { createTrustedTypesPolicy, sanitizeToTrustedHTML } from "@websec-kit/frontend";

const policy = createTrustedTypesPolicy(); // "websec"; null where unsupported
element.innerHTML = policy ? policy.createHTML(userHtml) : sanitizeHtml(userHtml);
// or simply:
element.innerHTML = sanitizeToTrustedHTML(userHtml);
```

`createTrustedTypesPolicy()` returns `null` where Trusted Types isn't
supported, or when the browser refuses the name (it isn't in your CSP's
`trusted-types` list). Calling it again with the same name and options
returns the same policy; the same name with different options throws.

Trade-off: once `require-trusted-types-for 'script'` is on, **every** HTML
sink in your app and its libraries must use a policy, or the browser throws.
Roll it out with `reportOnly: true` first and fix what the reports show.

## Framework recipes

React and Vue already escape text: `{comment}` in React and `{{ comment }}`
in Vue are safe. Use `sanitizeHtml` **only** when you must render HTML that a
user wrote.

**Plain JavaScript**

```js
import { sanitizeHtml, safeLinkProps } from "@websec-kit/frontend";

commentEl.textContent = plainText; // text: no sanitizer needed
bodyEl.innerHTML = sanitizeHtml(userHtml); // user HTML: sanitize
Object.assign(linkEl, safeLinkProps(userUrl, { newTab: true }));
```

**React**

```jsx
import { sanitizeHtml, safeLinkProps } from "@websec-kit/frontend";

function Comment({ html, website }) {
  // Sanitize right where the HTML is used, so unsanitized HTML can never reach the DOM.
  return (
    <article>
      <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(html) }} />
      <a {...safeLinkProps(website, { newTab: true })}>Website</a>
    </article>
  );
}
```

Don't sanitize once and store the result in state that other code might
change; don't build HTML strings by concatenating user input after
sanitizing.

**Vue**

```vue
<script setup>
import { computed } from "vue";
import { sanitizeHtml, safeLinkProps } from "@websec-kit/frontend";

const props = defineProps({ html: String, website: String });
const clean = computed(() => sanitizeHtml(props.html));
const link = computed(() => safeLinkProps(props.website, { newTab: true }));
</script>

<template>
  <div v-html="clean"></div>
  <a v-bind="link">Website</a>
</template>
```

## License

MIT
