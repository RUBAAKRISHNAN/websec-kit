import type { WindowLike } from "dompurify";

/** Browser build: the page's own window (undefined in a worker, where sanitizing is refused). */
export function domWindow(): WindowLike | undefined {
  return (globalThis as { window?: WindowLike }).window;
}
