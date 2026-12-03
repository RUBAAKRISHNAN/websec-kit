import { afterEach, describe, expect, it, vi } from "vitest";
import { createSecureFetch, secureFetch, SecureFetchError } from "../src/index";

const BASE = "https://app.example/page";

interface Call {
  url: string;
  init: RequestInit;
}

/** A fake server: /csrf-token hands out numbered tokens; other routes answer with `respond`. */
function mockFetch(
  respond: (call: Call, tokenNumber: number) => Response = () => new Response("ok"),
) {
  const calls: Call[] = [];
  let tokens = 0;
  const fetchFn = vi.fn((input: string | URL | Request, init: RequestInit = {}) => {
    const call = { url: input instanceof Request ? input.url : String(input), init };
    calls.push(call);
    if (new URL(call.url).pathname === "/csrf-token") {
      tokens++;
      return Promise.resolve(Response.json({ csrfToken: `token-${String(tokens)}` }));
    }
    return Promise.resolve(respond(call, tokens));
  });
  return { fetchFn: fetchFn as unknown as typeof fetch, calls, tokenCount: () => tokens };
}

const csrfFailure = () => Response.json({ error: { code: "CSRF_INVALID" } }, { status: 403 });
const headerOf = (call: Call | undefined, name: string) =>
  new Headers(call?.init.headers).get(name);

afterEach(() => {
  vi.useRealTimers();
});

describe("secureFetch", () => {
  it("sends the CSRF header only on unsafe methods, never in the URL", async () => {
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    await f("/a");
    await f("/a", { method: "HEAD" });
    await f("/a", { method: "post", body: "x" });
    await f("/a", { method: "PUT" });
    await f("/a", { method: "PATCH" });
    await f("/a", { method: "DELETE" });
    const api = calls.filter((c) => !c.url.endsWith("/csrf-token"));
    expect(api.map((c) => [c.init.method, headerOf(c, "x-csrf-token")])).toEqual([
      ["GET", null],
      ["HEAD", null],
      ["POST", "token-1"],
      ["PUT", "token-1"],
      ["PATCH", "token-1"],
      ["DELETE", "token-1"],
    ]);
    expect(calls.every((c) => !c.url.includes("token-"))).toBe(true);
  });

  it("fetches the token once for parallel requests", async () => {
    const { fetchFn, tokenCount } = mockFetch();
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    await Promise.all([
      f("/a", { method: "POST" }),
      f("/b", { method: "POST" }),
      f("/c", { method: "POST" }),
    ]);
    expect(tokenCount()).toBe(1);
  });

  it("uses a custom endpoint and header name", async () => {
    const { fetchFn, calls } = mockFetch();
    const fetchWithCustom = createSecureFetch({
      fetch: fetchFn,
      baseUrl: BASE,
      csrfEndpoint: "/csrf-token?v=2",
      csrfHeaderName: "x-xsrf",
    });
    await fetchWithCustom("/a", { method: "POST" });
    expect(headerOf(calls.at(-1), "x-xsrf")).toBe("token-1");
  });

  it("sends cookies only to the same origin or allowlisted origins", async () => {
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({
      fetch: fetchFn,
      baseUrl: BASE,
      allowedOrigins: ["https://api.example"],
    });
    await f("/same");
    await f("https://api.example/x");
    await f("/same", { credentials: "omit" });
    await f("/same", { credentials: "same-origin" });
    expect(calls.map((c) => c.init.credentials)).toEqual([
      "include",
      "include",
      "omit",
      "same-origin",
    ]);
  });

  it("does not send our CSRF token to another allowlisted origin", async () => {
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({
      fetch: fetchFn,
      baseUrl: BASE,
      allowedOrigins: ["https://api.example"],
    });
    await f("https://api.example/x", { method: "POST" });
    expect(headerOf(calls.at(-1), "x-csrf-token")).toBeNull();
  });

  it.each([
    "https://evil.example/steal",
    "//evil.example/x",
    "http://app.example/x",
    "https://app.example.evil.example/",
  ])("refuses %s before sending anything", async (url) => {
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    await expect(f(url, { method: "POST" })).rejects.toBeInstanceOf(SecureFetchError);
    expect(calls).toHaveLength(0);
  });

  it("refuses non-http protocols", async () => {
    const { fetchFn } = mockFetch();
    const f = createSecureFetch({
      fetch: fetchFn,
      baseUrl: BASE,
      allowedOrigins: ["https://api.example"],
    });
    await expect(f("javascript:alert(1)")).rejects.toThrow(/only sends http/);
  });

  it("retries ONCE with a fresh token after a CSRF failure", async () => {
    const { fetchFn, calls } = mockFetch((_call, token) =>
      token < 2 ? csrfFailure() : new Response("ok"),
    );
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    const res = await f("/a", { method: "POST", body: "x" });
    expect(res.status).toBe(200);
    const api = calls.filter((c) => !c.url.endsWith("/csrf-token"));
    expect(api.map((c) => headerOf(c, "x-csrf-token"))).toEqual(["token-1", "token-2"]);
  });

  it("does not loop when the server keeps refusing", async () => {
    const { fetchFn, calls } = mockFetch(() => csrfFailure());
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    const res = await f("/a", { method: "POST" });
    expect(res.status).toBe(403);
    expect(calls.filter((c) => !c.url.endsWith("/csrf-token"))).toHaveLength(2);
  });

  it("does not retry other 403s or one-shot stream bodies", async () => {
    const other = mockFetch(() =>
      Response.json({ error: { code: "FORBIDDEN_OWNER" } }, { status: 403 }),
    );
    await createSecureFetch({ fetch: other.fetchFn, baseUrl: BASE })("/a", { method: "POST" });
    expect(other.calls.filter((c) => !c.url.endsWith("/csrf-token"))).toHaveLength(1);

    const notJson = mockFetch(() => new Response("forbidden", { status: 403 }));
    await createSecureFetch({ fetch: notJson.fetchFn, baseUrl: BASE })("/a", { method: "POST" });
    expect(notJson.calls.filter((c) => !c.url.endsWith("/csrf-token"))).toHaveLength(1);

    const stream = mockFetch(() => csrfFailure());
    const body = new ReadableStream({
      start: (c) => {
        c.close();
      },
    });
    await createSecureFetch({ fetch: stream.fetchFn, baseUrl: BASE })("/a", {
      method: "POST",
      body,
    });
    expect(stream.calls.filter((c) => !c.url.endsWith("/csrf-token"))).toHaveLength(1);
  });

  it("refuses redirects when the CSRF token is attached (a caller's 'manual' is kept)", async () => {
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    await f("/a", { method: "POST" });
    await f("/a", { method: "POST", redirect: "follow" });
    await f("/a", { method: "POST", redirect: "manual" });
    await f("/a");
    const api = calls.filter((c) => !c.url.endsWith("/csrf-token"));
    expect(api.map((c) => c.init.redirect)).toEqual(["error", "error", "manual", undefined]);
    const token = calls.find((c) => c.url.endsWith("/csrf-token"));
    expect(token?.init.redirect).toBe("error");
  });

  it("refuses a csrfEndpoint on an origin that isn't trusted", async () => {
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({
      fetch: fetchFn,
      baseUrl: BASE,
      csrfEndpoint: "https://evil.example/csrf-token",
    });
    await expect(f("/a", { method: "POST" })).rejects.toThrow(/refused csrfEndpoint/);
    expect(calls).toHaveLength(0);
    const allowed = createSecureFetch({
      fetch: fetchFn,
      baseUrl: BASE,
      csrfEndpoint: "https://api.example/csrf-token",
      allowedOrigins: ["https://api.example"],
    });
    await allowed("https://api.example/x", { method: "POST" });
    expect(headerOf(calls.at(-1), "x-csrf-token")).toBe("token-1");
  });

  it("one caller aborting doesn't fail other callers waiting for the same token", async () => {
    let release: (() => void) | undefined;
    const tokenSignals: (AbortSignal | null | undefined)[] = [];
    const fetchFn = vi.fn((input: string | URL | Request, init: RequestInit = {}) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith("/csrf-token")) {
        tokenSignals.push(init.signal);
        return new Promise<Response>((resolve) => {
          release = () => {
            resolve(Response.json({ csrfToken: "t" }));
          };
        });
      }
      return Promise.resolve(new Response("ok"));
    }) as unknown as typeof fetch;
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    const controller = new AbortController();
    const first = f("/a", { method: "POST", signal: controller.signal });
    const second = f("/b", { method: "POST" });
    const firstFails = expect(first).rejects.toThrow();
    controller.abort(new Error("user left the page"));
    await firstFails;
    release?.();
    expect((await second).status).toBe(200);
    // The token request had its own signal, not the first caller's.
    expect(tokenSignals[0]).not.toBe(controller.signal);
    expect(tokenSignals[0]?.aborted).toBe(false);
  });

  it("works where AbortSignal.any is missing", async () => {
    vi.stubGlobal(
      "AbortSignal",
      Object.assign(Object.create(AbortSignal) as object, {
        timeout: AbortSignal.timeout.bind(AbortSignal),
        any: undefined,
      }),
    );
    const { fetchFn, calls } = mockFetch();
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    const controller = new AbortController();
    await f("/a", { signal: controller.signal });
    controller.abort();
    expect(calls[0]?.init.signal?.aborted).toBe(true);
    const already = new AbortController();
    already.abort();
    await f("/b", { signal: already.signal });
    expect(calls[1]?.init.signal?.aborted).toBe(true);
    vi.unstubAllGlobals();
  });

  it("aborts after the timeout", async () => {
    vi.useFakeTimers();
    const hanging = vi.fn(
      (_url: string | URL | Request, init: RequestInit = {}) =>
        new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            reject(init.signal?.reason as Error);
          });
        }),
    );
    const f = createSecureFetch({
      fetch: hanging as unknown as typeof fetch,
      baseUrl: BASE,
      timeoutMs: 1000,
    });
    const pending = f("/slow");
    const check = expect(pending).rejects.toThrow(/timed out after 1000 ms/);
    await vi.advanceTimersByTimeAsync(1000);
    await check;
  });

  it("still honours the caller's own abort signal", async () => {
    const controller = new AbortController();
    const { fetchFn, calls } = mockFetch();
    await createSecureFetch({ fetch: fetchFn, baseUrl: BASE })("/a", { signal: controller.signal });
    controller.abort();
    expect(calls[0]?.init.signal?.aborted).toBe(true);
  });

  it("reports a broken token route clearly and tries again next time", async () => {
    let fail = true;
    const fetchFn = vi.fn((input: string | URL | Request) =>
      Promise.resolve(
        (input instanceof Request ? input.url : String(input)).endsWith("/csrf-token")
          ? fail
            ? new Response("nope", { status: 500 })
            : Response.json({ csrfToken: "t" })
          : new Response("ok"),
      ),
    ) as unknown as typeof fetch;
    const f = createSecureFetch({ fetch: fetchFn, baseUrl: BASE });
    await expect(f("/a", { method: "POST" })).rejects.toThrow(/HTTP 500/);
    fail = false;
    expect((await f("/a", { method: "POST" })).status).toBe(200);
  });

  it("rejects a token route that returns no token", async () => {
    const fetchFn = vi.fn(() =>
      Promise.resolve(Response.json({ nope: 1 })),
    ) as unknown as typeof fetch;
    await expect(
      createSecureFetch({ fetch: fetchFn, baseUrl: BASE })("/a", { method: "POST" }),
    ).rejects.toThrow(/did not return/);
  });

  it("needs a baseUrl outside a browser, and a fetch function", async () => {
    await expect(createSecureFetch({ fetch: mockFetch().fetchFn })("/a")).rejects.toThrow(
      /baseUrl/,
    );
    await expect(secureFetch("/a")).rejects.toThrow(/baseUrl/);
    vi.stubGlobal("fetch", undefined);
    await expect(createSecureFetch({ baseUrl: BASE })("/a")).rejects.toThrow(/No fetch/);
    vi.unstubAllGlobals();
  });
});
