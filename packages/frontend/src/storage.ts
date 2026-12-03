/*
 * Storage for NON-sensitive UI preferences (theme, collapsed panels, last
 * tab). Never for tokens: any script that runs on the page, including an
 * XSS payload or a compromised npm package, can read localStorage. A
 * session in an httpOnly cookie can't be read by JavaScript at all.
 *
 * The key and value checks below are a safety net that catches common
 * mistakes (a key like "authToken", or a JWT under any key). They are not
 * a guarantee: an opaque random token stored under the key "x" isn't
 * detected.
 */

/** Key names that suggest a secret. */
const SENSITIVE_KEY = /token|jwt|secret|password|auth|session|bearer/i;
/** A JWT (header.payload.signature, header starting with base64url "{\"") stored under an innocent key. */
const JWT_LIKE = /\beyJ[\w-]*\.[\w-]+\.[\w-]*/;

export class SafeStorageError extends Error {
  override name = "SafeStorageError";
}

export interface SafeStorage {
  /** The stored string, or null. */
  get(key: string): string | null;
  /** Stores a string. Throws SafeStorageError for keys that look like secrets. */
  set(key: string, value: string): void;
  remove(key: string): void;
}

type StorageKind = "local" | "session";

/**
 * localStorage/sessionStorage can be missing (Node), blocked (privacy
 * settings, some iframes) or full. Every call is wrapped; when the real
 * storage fails, values live in memory for this page instead.
 */
export function createSafeStorage(kind: StorageKind = "local"): SafeStorage {
  const memory = new Map<string, string>();
  const real = (): Storage | undefined => {
    try {
      const store = (globalThis as Partial<Record<"localStorage" | "sessionStorage", Storage>>)[
        kind === "local" ? "localStorage" : "sessionStorage"
      ];
      return store ?? undefined;
    } catch {
      return undefined; // accessing the property itself can throw (SecurityError)
    }
  };

  return {
    get(key) {
      try {
        const store = real();
        if (store !== undefined) return store.getItem(key) ?? memory.get(key) ?? null;
      } catch {
        // fall back to memory
      }
      return memory.get(key) ?? null;
    },
    set(key, value) {
      // Untyped callers could pass anything; Storage would silently turn it
      // into a string ("[object Object]"), so refuse instead.
      if (typeof key !== "string" || typeof value !== "string") {
        throw new SafeStorageError("safeStorage stores string keys and string values only.");
      }
      if (SENSITIVE_KEY.test(key)) {
        throw new SafeStorageError(
          `safeStorage refused key "${key}": it looks like a secret. Keep tokens and sessions in httpOnly cookies set by the server, never in localStorage or sessionStorage.`,
        );
      }
      if (JWT_LIKE.test(value)) {
        throw new SafeStorageError(
          `safeStorage refused the value for "${key}": it looks like a JWT. Keep tokens in httpOnly cookies set by the server.`,
        );
      }
      try {
        const store = real();
        if (store !== undefined) {
          store.setItem(key, value);
          memory.delete(key);
          return;
        }
      } catch {
        // blocked or full: keep it in memory
      }
      memory.set(key, value);
    },
    remove(key) {
      memory.delete(key);
      try {
        real()?.removeItem(key);
      } catch {
        // nothing more to do
      }
    },
  };
}

let defaultStorage: SafeStorage | undefined;

/** A shared createSafeStorage("local"), created on first use. */
export const safeStorage: SafeStorage = {
  get: (key) => (defaultStorage ??= createSafeStorage("local")).get(key),
  set: (key, value) => {
    (defaultStorage ??= createSafeStorage("local")).set(key, value);
  },
  remove: (key) => {
    (defaultStorage ??= createSafeStorage("local")).remove(key);
  },
};
