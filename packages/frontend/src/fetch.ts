import { defaultBase } from "./url";

/*
 * fetch() with websec-kit's CSRF protocol built in:
 * - unsafe methods (anything but GET/HEAD/OPTIONS) send the CSRF token in a
 *   header, never in the URL;
 * - cookies go only to our own origin or origins you list;
 * - requests to any other absolute origin are refused before they are sent;
 * - every request has a timeout.
 */

export interface SecureFetchOptions {
  /** The websec-kit token route (security.csrfRoute()). Default "/csrf-token". */
  csrfEndpoint?: string;
  /** Must match the server's csrf.headerName. Default "x-csrf-token". */
  csrfHeaderName?: string;
  /**
   * Other origins that may receive requests WITH cookies, e.g. "https://api.example.com".
   * They never receive the CSRF header: the token only goes to the origin of
   * csrfEndpoint, which must itself be this page's origin or listed here.
   */
  allowedOrigins?: readonly string[];
  /**
   * Abort after this many milliseconds. Default 30000. Covers the request
   * until the response headers arrive (and the CSRF token request); reading
   * a large body afterwards is not limited.
   */
  timeoutMs?: number;
  /** The fetch to use. Default globalThis.fetch. */
  fetch?: typeof fetch;
  /** Base for relative URLs. Default the page's URL (required outside a browser). */
  baseUrl?: string;
}

export class SecureFetchError extends Error {
  override name = "SecureFetchError";
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const DEFAULT_TIMEOUT_MS = 30_000;

/** A body that can be sent twice (a stream can only be read once). */
function isReplayable(body: RequestInit["body"]): boolean {
  return !(typeof ReadableStream !== "undefined" && body instanceof ReadableStream);
}

async function isCsrfFailure(response: Response): Promise<boolean> {
  if (response.status !== 403) return false;
  try {
    const body = (await response.clone().json()) as { error?: { code?: unknown } } | null;
    return body?.error?.code === "CSRF_INVALID";
  } catch {
    return false;
  }
}

/** Rejects as soon as `signal` aborts, even if `promise` is still pending. */
function untilAborted<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason as Error);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(signal.reason as Error);
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(resolve, reject).finally(() => {
      signal.removeEventListener("abort", onAbort);
    });
  });
}

/**
 * The caller's signal and our timeout as one signal. AbortSignal.any is
 * missing in some older browsers; there the caller's abort is forwarded by
 * hand.
 */
function combine(caller: AbortSignal | null | undefined, ours: AbortController): AbortSignal {
  if (caller === undefined || caller === null) return ours.signal;
  if (typeof AbortSignal.any === "function") return AbortSignal.any([caller, ours.signal]);
  if (caller.aborted) ours.abort(caller.reason);
  else
    caller.addEventListener(
      "abort",
      () => {
        ours.abort(caller.reason);
      },
      { once: true },
    );
  return ours.signal;
}

/**
 * Requests only reach this point for our origin or an allowlisted one, so
 * cookies may be included. The caller can only narrow that, never widen it.
 */
function credentialsFor(requested: RequestCredentials | undefined): RequestCredentials {
  if (requested === "omit" || requested === "same-origin") return requested;
  return "include";
}

export type SecureFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

export function createSecureFetch(options: SecureFetchOptions = {}): SecureFetch {
  const csrfEndpoint = options.csrfEndpoint ?? "/csrf-token";
  const headerName = options.csrfHeaderName ?? "x-csrf-token";
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const allowed = new Set((options.allowedOrigins ?? []).map((o) => new URL(o).origin));
  let tokenRequest: Promise<string> | undefined;

  const doFetch = (url: URL, init: RequestInit): Promise<Response> => {
    const f = options.fetch ?? globalThis.fetch;
    if (typeof f !== "function")
      throw new SecureFetchError("No fetch() available; pass options.fetch.");
    return f(url, init);
  };

  const base = (): string => {
    const value = defaultBase(options.baseUrl);
    if (
      options.baseUrl === undefined &&
      value === "http://localhost/" &&
      typeof window === "undefined"
    ) {
      throw new SecureFetchError("secureFetch needs options.baseUrl outside a browser.");
    }
    return value;
  };

  /**
   * One token request at a time; parallel callers share it. A failed request
   * is forgotten. It has its OWN timeout rather than the first caller's
   * signal, so one caller aborting can't fail everyone else's request; each
   * caller still stops waiting when its own signal aborts.
   */
  const csrfToken = (signal: AbortSignal): Promise<string> => {
    tokenRequest ??= (async () => {
      const response = await doFetch(new URL(csrfEndpoint, base()), {
        method: "GET",
        credentials: "include",
        headers: { accept: "application/json" },
        // A redirected token response could come from somewhere else.
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok)
        throw new SecureFetchError(`Could not get a CSRF token (HTTP ${String(response.status)}).`);
      const body = (await response.json()) as { csrfToken?: unknown };
      if (typeof body.csrfToken !== "string" || body.csrfToken === "") {
        throw new SecureFetchError("The CSRF token route did not return { csrfToken }.");
      }
      return body.csrfToken;
    })();
    const pending = tokenRequest;
    pending.catch(() => {
      if (tokenRequest === pending) tokenRequest = undefined;
    });
    return untilAborted(pending, signal);
  };

  return async function secureFetch(input, init = {}) {
    const pageBase = base();
    const url = new URL(String(input), pageBase);
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new SecureFetchError(`secureFetch only sends http(s) requests, not ${url.protocol}`);
    }
    const sameOrigin = url.origin === new URL(pageBase).origin;
    if (!sameOrigin && !allowed.has(url.origin)) {
      throw new SecureFetchError(
        `secureFetch refused a request to ${url.origin}: it is not this page's origin and not in allowedOrigins.`,
      );
    }
    const method = (init.method ?? "GET").toUpperCase();
    const unsafe = !SAFE_METHODS.has(method);
    // The token only goes to the origin that issued it, and that origin
    // must itself be trusted (a csrfEndpoint on another site would receive
    // our cookies when the token is fetched).
    const tokenOrigin = new URL(csrfEndpoint, pageBase).origin;
    if (tokenOrigin !== new URL(pageBase).origin && !allowed.has(tokenOrigin)) {
      throw new SecureFetchError(
        `secureFetch refused csrfEndpoint on ${tokenOrigin}: it is not this page's origin and not in allowedOrigins.`,
      );
    }
    const sendToken = unsafe && url.origin === tokenOrigin;
    // With the token attached, a redirect would carry the header to wherever
    // the server points, possibly another origin. Refuse redirects then
    // (a caller asking for "manual" handles them itself and keeps that).
    const redirect: RequestRedirect | undefined = sendToken
      ? init.redirect === "manual"
        ? "manual"
        : "error"
      : init.redirect;

    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;

    const send = async (fresh: boolean, signal: AbortSignal): Promise<Response> => {
      const headers = new Headers(init.headers);
      if (sendToken) {
        if (fresh) tokenRequest = undefined;
        headers.set(headerName, await csrfToken(signal));
      }
      const request: RequestInit = {
        ...init,
        method,
        headers,
        credentials: credentialsFor(init.credentials),
        signal,
      };
      if (redirect !== undefined) request.redirect = redirect;
      return doFetch(url, request);
    };

    try {
      timer = setTimeout(() => {
        controller.abort(new SecureFetchError(`Request timed out after ${String(timeoutMs)} ms.`));
      }, timeoutMs);
      const signal = combine(init.signal, controller);
      const first = await send(false, signal);
      // The token may have expired or the cookie changed: get a new one and retry ONCE.
      if (sendToken && isReplayable(init.body) && (await isCsrfFailure(first))) {
        return await send(true, signal);
      }
      return first;
    } finally {
      clearTimeout(timer);
    }
  };
}

let defaultFetch: SecureFetch | undefined;

/** createSecureFetch() with the defaults, created on first use. */
export const secureFetch: SecureFetch = (input, init) =>
  (defaultFetch ??= createSecureFetch())(input, init);
