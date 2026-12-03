import type { WindowLike } from "dompurify";
import { JSDOM } from "jsdom";

/*
 * Node build: DOMPurify needs a DOM. When the process already has one
 * (a jsdom test environment, an SSR setup that defines `window`) we use it;
 * otherwise a private jsdom window is created on FIRST USE, never at import.
 * The browser build swaps this file for window.browser.ts (see tsup.config.ts),
 * so bundlers never see jsdom.
 */
let privateWindow: WindowLike | undefined;

export function domWindow(): WindowLike | undefined {
  const page = (globalThis as { window?: WindowLike }).window;
  if (page?.document !== undefined) return page;
  privateWindow ??= new JSDOM("<!DOCTYPE html>").window as unknown as WindowLike;
  return privateWindow;
}
