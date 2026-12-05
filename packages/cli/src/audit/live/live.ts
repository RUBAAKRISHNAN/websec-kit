import { CliError } from "../../errors";
import { result, type CheckResult, type Finding, type Skipped } from "../types";

/*
 * Checks against a running server you own. Only GET requests are sent, all
 * to the origin you gave. The rate-limit burst sends up to 150 requests;
 * turn it off with --no-burst.
 */

export interface LiveOptions {
  fetch: typeof fetch;
  /** false with --no-burst. */
  burst: boolean;
}

const PROBE_ORIGIN = "https://websec-audit.invalid";
const BURST_LIMIT = 150;
const REQUEST_TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
/** HSTS shorter than this (180 days) protects too briefly; websec-kit sends one year. */
const MIN_HSTS_SECONDS = 15_552_000;
/** Badly encoded paths make many frameworks throw, which shows how errors are rendered. */
const ERROR_PATHS = ["/%E0%A4%A", "/api/%E0%A4%A", "/websec-audit-missing-page"];
/** A stack frame ("at fn (/srv/app.js:10:5)"), an absolute file path, or node_modules. */
const STACK_TRACE =
  /\bat\s+\S*\s*\(?(?:[A-Za-z]:\\|\/)[^\s)]+:\d+:\d+\)?|node_modules[\\/]|[A-Za-z]:\\[\w\\. -]+\.[cm]?js\b|\/(?:home|srv|usr|app|var)\/[\w/.-]+\.[cm]?js\b/;

const isLocal = (url: URL): boolean =>
  ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) || url.hostname.endsWith(".localhost");

export async function runLiveChecks(target: string, options: LiveOptions): Promise<CheckResult> {
  const url = new URL(target);
  const get = (address: string | URL, headers: Record<string, string> = {}) =>
    options.fetch(address, {
      method: "GET",
      redirect: "manual",
      headers,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

  const findings: Finding[] = [];
  const skipped: Skipped[] = [];

  // The home page, following redirects on the same origin (e.g. "/" -> "/login")
  // so headers are checked on a real page, not just on a redirect.
  let home: Response | undefined;
  let address = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    try {
      home = await get(address, { origin: PROBE_ORIGIN });
      await home.arrayBuffer();
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new CliError(`Could not reach ${address.href} (${reason}). Is the server running?`);
    }
    const location = home.headers.get("location");
    if (!REDIRECT_STATUSES.has(home.status) || location === null) break;
    const next = new URL(location, address);
    if (next.origin !== url.origin) {
      skipped.push({
        id: "redirect",
        reason: `${address.pathname} redirects to another origin (${next.origin}), which is not checked; headers were read from the redirect itself`,
      });
      break;
    }
    if (hop === MAX_REDIRECTS) {
      skipped.push({
        id: "redirect",
        reason: `more than ${String(MAX_REDIRECTS)} redirects; headers were read from the last one`,
      });
      break;
    }
    address = next;
  }
  if (home === undefined) throw new CliError(`Could not reach ${url.href}.`);

  const https = url.protocol === "https:";
  const page = home;
  // A live check "passed" when it added no finding and skipped nothing (so
  // "headers" never passes on plain http, where HSTS can't be checked), and
  // when it had something to look at ("cookies" needs at least one cookie).
  const passed: string[] = [];
  const step = async (
    name: string,
    run: () => void | Promise<void>,
    sawSomething = true,
  ): Promise<void> => {
    const findingsBefore = findings.length;
    const skippedBefore = skipped.length;
    await run();
    if (sawSomething && findings.length === findingsBefore && skipped.length === skippedBefore) {
      passed.push(name);
    }
  };
  await step("headers", () => {
    checkHeaders(page.headers, https, findings, skipped);
  });
  await step(
    "cookies",
    () => {
      checkCookies(page.headers.getSetCookie(), https, isLocal(url), findings);
    },
    page.headers.getSetCookie().length > 0,
  );
  await step("cors", () => {
    checkCors(page.headers, findings);
  });
  await step("leakage", () => {
    checkLeakage(page.headers, findings);
  });
  await step("https-redirect", () => checkHttpsRedirect(url, get, findings, skipped));
  await step("error-pages", () => checkErrorPages(url, get, findings));
  // Last, so the burst's 429s don't affect the other checks.
  if (options.burst) await step("rate-limit", () => checkRateLimit(url, get, findings, skipped));
  else skipped.push({ id: "rate-limit", reason: "--no-burst was given" });
  return { ...result(findings, skipped), passed };
}

function checkHeaders(
  headers: Headers,
  https: boolean,
  findings: Finding[],
  skipped: Skipped[],
): void {
  const csp = headers.get("content-security-policy");
  if (csp === null) {
    findings.push({
      id: "csp-missing",
      severity: "high",
      title: "No Content-Security-Policy header",
      detail: "CSP is the main browser-side defence when an XSS bug slips through.",
      fix: "Use websec-kit's default CSP (script-src 'self'), or helmet's contentSecurityPolicy.",
    });
  } else {
    const directives = new Map(
      csp.split(";").map((part) => {
        const [name = "", ...values] = part.trim().split(/\s+/);
        return [name.toLowerCase(), values] as const;
      }),
    );
    const scripts = directives.get("script-src") ?? directives.get("default-src") ?? [];
    const hasNonceOrHash = scripts.some((v) => /^'(?:nonce|sha256|sha384|sha512)-/.test(v));
    // Neither directive at all: the policy doesn't restrict scripts (e.g. only frame-ancestors).
    const unrestricted = !directives.has("script-src") && !directives.has("default-src");
    const weak =
      unrestricted ||
      (scripts.includes("'unsafe-inline'") && !hasNonceOrHash) ||
      scripts.includes("'unsafe-eval'") ||
      scripts.some((v) => v === "*" || v === "http:" || v === "https:" || v === "data:");
    if (weak) {
      findings.push({
        id: "csp-weak",
        severity: "medium",
        title: "Content-Security-Policy allows inline or untrusted scripts",
        detail: unrestricted
          ? "The policy has neither script-src nor default-src, so it doesn't restrict scripts at all."
          : `script-src is "${scripts.join(" ")}", so an injected <script> may still run.`,
        fix: "Set script-src 'self' (or default-src 'self') without 'unsafe-inline' / 'unsafe-eval' / wildcards; use nonces (websec-kit's security.cspNonce()) for inline scripts you need.",
        location: "Content-Security-Policy",
      });
    }
  }

  if (!https) {
    skipped.push({ id: "hsts", reason: "HSTS only applies to https URLs" });
  } else if (
    Number(
      /max-age\s*=\s*"?(\d+)/i.exec(headers.get("strict-transport-security") ?? "")?.[1] ?? 0,
    ) < MIN_HSTS_SECONDS
  ) {
    findings.push({
      id: "hsts-missing",
      severity: "high",
      title: "No (or a short) Strict-Transport-Security header",
      detail: "Browsers may still try plain http first, where the connection can be intercepted.",
      fix: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains (websec-kit does by default).",
    });
  }

  if (headers.get("x-content-type-options")?.toLowerCase() !== "nosniff") {
    findings.push({
      id: "nosniff-missing",
      severity: "medium",
      title: "No X-Content-Type-Options: nosniff",
      detail: "Browsers may guess a file's type, so an uploaded file can be run as script.",
      fix: "Send X-Content-Type-Options: nosniff (websec-kit does by default).",
    });
  }
  if (!/frame-ancestors/i.test(csp ?? "") && headers.get("x-frame-options") === null) {
    findings.push({
      id: "frame-protection-missing",
      severity: "medium",
      title: "Pages can be framed by any site",
      detail:
        "Another site can show your page in an invisible frame and trick users into clicking (clickjacking).",
      fix: "Send CSP frame-ancestors 'none' (and X-Frame-Options: DENY for old browsers).",
    });
  }
  if (headers.get("referrer-policy") === null) {
    findings.push({
      id: "referrer-policy-missing",
      severity: "low",
      title: "No Referrer-Policy header",
      detail:
        "Full URLs (which can contain ids or tokens) are sent to other sites in the Referer header.",
      fix: "Send Referrer-Policy: no-referrer (or strict-origin-when-cross-origin).",
    });
  }
}

function checkCookies(
  setCookies: string[],
  https: boolean,
  local: boolean,
  findings: Finding[],
): void {
  for (const cookie of setCookies) {
    const [pair = "", ...attributes] = cookie.split(";").map((part) => part.trim());
    const name = pair.split("=")[0] ?? "";
    const has = (flag: string) => attributes.some((a) => a.toLowerCase().startsWith(flag));
    if (!has("httponly")) {
      findings.push({
        id: "cookie-not-httponly",
        severity: "medium",
        title: "Cookie readable by JavaScript",
        detail: `Cookie "${name}" has no HttpOnly flag, so an XSS bug can steal it.`,
        fix: "Set HttpOnly on session and auth cookies (websec-kit's security.secureCookie() does).",
        location: name,
      });
    }
    if (!has("samesite")) {
      findings.push({
        id: "cookie-no-samesite",
        severity: "medium",
        title: "Cookie without SameSite",
        detail: `Cookie "${name}" has no SameSite attribute; set it explicitly so cross-site requests don't carry it.`,
        fix: "Set SameSite=Lax (or Strict).",
        location: name,
      });
    }
    if (!has("secure") && (https || !local)) {
      findings.push({
        id: "cookie-not-secure",
        severity: https ? "high" : "low",
        title: "Cookie can be sent over plain http",
        detail: `Cookie "${name}" has no Secure flag, so it can travel unencrypted.`,
        fix: "Set Secure on every cookie in production (and serve the site over https only).",
        location: name,
      });
    }
  }
}

function checkCors(headers: Headers, findings: Finding[]): void {
  const allowed = headers.get("access-control-allow-origin");
  const credentials = headers.get("access-control-allow-credentials") === "true";
  if (allowed === PROBE_ORIGIN && credentials) {
    findings.push({
      id: "cors-reflects-origin-with-credentials",
      severity: "critical",
      title: "CORS allows ANY site to read responses with the user's cookies",
      detail: `The server echoed our made-up origin ${PROBE_ORIGIN} and allows credentials, so any website can read logged-in users' data.`,
      fix: "List the exact origins that may call the API (websec-kit cors.origins); never reflect the Origin header.",
    });
  } else if (allowed === PROBE_ORIGIN) {
    findings.push({
      id: "cors-reflects-origin",
      severity: "medium",
      title: "CORS allows any origin",
      detail: `The server echoed our made-up origin ${PROBE_ORIGIN}.`,
      fix: "List the exact origins that may call the API (websec-kit cors.origins).",
    });
  } else if (allowed === "*") {
    findings.push({
      id: "cors-wildcard",
      severity: "medium",
      title: "CORS allows any origin (*)",
      detail:
        "Any website can read these responses. Fine for truly public data, risky for anything else.",
      fix: "List the exact origins that may call the API (websec-kit cors.origins).",
    });
  }
}

function checkLeakage(headers: Headers, findings: Finding[]): void {
  const poweredBy = headers.get("x-powered-by");
  if (poweredBy !== null) {
    findings.push({
      id: "x-powered-by",
      severity: "low",
      title: "X-Powered-By reveals the framework",
      detail: `X-Powered-By: ${poweredBy} tells attackers which exploits to try.`,
      fix: 'app.disable("x-powered-by") (websec-kit removes it by default).',
    });
  }
  const server = headers.get("server");
  if (server !== null && /\d/.test(server)) {
    findings.push({
      id: "server-version",
      severity: "low",
      title: "Server header reveals a version",
      detail: `Server: ${server}`,
      fix: "Hide the version in your web server or proxy config (e.g. nginx server_tokens off).",
    });
  }
}

type Get = (address: string | URL, headers?: Record<string, string>) => Promise<Response>;

async function checkHttpsRedirect(
  url: URL,
  get: Get,
  findings: Finding[],
  skipped: Skipped[],
): Promise<void> {
  if (isLocal(url)) {
    skipped.push({ id: "https-redirect", reason: "not applicable on localhost" });
    return;
  }
  const plain = new URL(url.href);
  plain.protocol = "http:";
  plain.port = "";
  let response: Response;
  try {
    response = await get(plain);
    await response.arrayBuffer();
  } catch {
    // Nothing answers on plain http at all: nothing to redirect.
    return;
  }
  const location = response.headers.get("location") ?? "";
  const redirects =
    [301, 302, 307, 308].includes(response.status) && location.startsWith("https://");
  if (!redirects) {
    findings.push({
      id: "no-https-redirect",
      severity: "high",
      title: "Plain http is served instead of redirecting to https",
      detail: `${plain.href} answered ${String(response.status)} without redirecting to https.`,
      fix: "Redirect all http requests to https with a 301/308 (usually in the proxy or load balancer).",
    });
  }
}

async function checkErrorPages(url: URL, get: Get, findings: Finding[]): Promise<void> {
  for (const path of ERROR_PATHS) {
    let body: string;
    try {
      const response = await get(new URL(path, url.origin));
      body = await response.text();
    } catch {
      continue;
    }
    if (STACK_TRACE.test(body)) {
      findings.push({
        id: "stack-trace-leak",
        severity: "high",
        title: "Error pages show stack traces",
        detail: `GET ${path} returned an error page with file paths or stack frames, which map out your code for attackers.`,
        fix: "Run with NODE_ENV=production and use an error handler that returns a generic message (websec-kit's security.errorHandler()).",
        location: path,
      });
      return;
    }
  }
}

async function checkRateLimit(
  url: URL,
  get: Get,
  findings: Finding[],
  skipped: Skipped[],
): Promise<void> {
  // Sequential, so this is a burst from one client, not a flood.
  for (let i = 0; i < BURST_LIMIT; i++) {
    let status: number;
    try {
      const response = await get(url);
      status = response.status;
      await response.arrayBuffer();
    } catch (error) {
      // Can't tell: the server may have dropped us (a limit) or just failed. Say so.
      const reason = error instanceof Error ? error.message : String(error);
      skipped.push({
        id: "rate-limit",
        reason: `request ${String(i + 1)} of the burst failed (${reason}), so the result is unknown`,
      });
      return;
    }
    if (status === 429) return;
  }
  findings.push({
    id: "no-rate-limit",
    severity: "high",
    title: `No rate limit: ${String(BURST_LIMIT)} quick requests were all answered`,
    detail: "Without a limit, passwords can be guessed and pages scraped at full speed.",
    fix: "Use websec-kit's global rate limit and security.authLimiter() on login routes (or express-rate-limit).",
  });
}
