// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createSafeStorage,
  getCspNonce,
  safeStorage,
  SafeStorageError,
  safeUrl,
  isSameOrigin,
} from "../src/index";

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
  sessionStorage.clear();
  document.head.innerHTML = "";
  delete document.documentElement.dataset["cspNonce"];
});

describe("safeStorage", () => {
  it("stores preferences in localStorage and sessionStorage", () => {
    safeStorage.set("theme", "dark");
    expect(localStorage.getItem("theme")).toBe("dark");
    expect(safeStorage.get("theme")).toBe("dark");
    safeStorage.remove("theme");
    expect(safeStorage.get("theme")).toBeNull();
    const session = createSafeStorage("session");
    session.set("tab", "2");
    expect(sessionStorage.getItem("tab")).toBe("2");
  });

  it.each([
    "token",
    "accessToken",
    "JWT",
    "client_secret",
    "password",
    "Authorization",
    "sessionId",
    "bearer",
  ])("refuses the secret-looking key %s", (key) => {
    expect(() => {
      safeStorage.set(key, "x");
    }).toThrow(SafeStorageError);
    expect(() => {
      safeStorage.set(key, "x");
    }).toThrow(/httpOnly cookies/);
    expect(localStorage.length).toBe(0);
  });

  it("refuses a JWT stored under an innocent key, and non-string keys or values", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXNpZ25hdHVyZQ";
    expect(() => {
      safeStorage.set("x", jwt);
    }).toThrow(/looks like a JWT/);
    expect(() => {
      safeStorage.set("prefs", JSON.stringify({ cached: jwt }));
    }).toThrow(SafeStorageError);
    expect(() => {
      safeStorage.set({} as never, "v");
    }).toThrow(/string keys/);
    expect(() => {
      safeStorage.set("k", { a: 1 } as never);
    }).toThrow(/string values/);
    expect(localStorage.length).toBe(0);
    // Ordinary dotted values are fine.
    safeStorage.set("version", "1.2.3");
    expect(safeStorage.get("version")).toBe("1.2.3");
  });

  it("falls back to memory when storage is blocked", () => {
    const blocked = {
      getItem: () => {
        throw new Error("SecurityError");
      },
      setItem: () => {
        throw new Error("QuotaExceededError");
      },
      removeItem: () => {
        throw new Error("SecurityError");
      },
    };
    vi.stubGlobal("localStorage", blocked);
    const store = createSafeStorage("local");
    store.set("theme", "dark");
    expect(store.get("theme")).toBe("dark");
    store.remove("theme");
    expect(store.get("theme")).toBeNull();
  });

  it("falls back to memory when even reading the property throws", () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, "sessionStorage");
    Object.defineProperty(globalThis, "sessionStorage", {
      configurable: true,
      get() {
        throw new Error("SecurityError");
      },
    });
    const store = createSafeStorage("session");
    store.set("x", "1");
    expect(store.get("x")).toBe("1");
    store.remove("x");
    expect(store.get("x")).toBeNull();
    // Restore jsdom's own sessionStorage for the next tests.
    if (original !== undefined) Object.defineProperty(globalThis, "sessionStorage", original);
  });
});

describe("getCspNonce", () => {
  it("reads the meta tag the server renders", () => {
    document.head.innerHTML = '<meta name="csp-nonce" content="abc123">';
    expect(getCspNonce()).toBe("abc123");
  });

  it("falls back to <html data-csp-nonce>", () => {
    document.documentElement.dataset["cspNonce"] = "fromdata";
    expect(getCspNonce()).toBe("fromdata");
  });

  it("returns an empty string when there is no nonce", () => {
    expect(getCspNonce()).toBe("");
  });
});

describe("helpers use the page URL in a browser", () => {
  it("resolves relative URLs against location", () => {
    expect(isSameOrigin("/api")).toBe(true);
    expect(isSameOrigin("https://other.example/")).toBe(false);
    expect(safeUrl("/x")).toBe("/x");
  });
});

describe("browser build window", () => {
  it("uses the page's own window", async () => {
    const { domWindow } = await import("../src/env/window.browser");
    expect(domWindow()).toBe(window);
  });
});
