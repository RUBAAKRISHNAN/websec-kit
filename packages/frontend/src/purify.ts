import createDOMPurify, { type DOMPurify } from "dompurify";
import { domWindow } from "./env/window";

/*
 * Our OWN DOMPurify instance, created on first use. DOMPurify keeps its
 * config (setConfig) and hooks (addHook) per instance; the default export is
 * one instance shared by every library on the page. Using a private instance
 * means an app's own setConfig() or hooks can never widen what our
 * sanitizer allows, and our hooks never leak into theirs.
 */
let instance: DOMPurify | undefined;

/**
 * The private instance, or undefined when there is no usable DOM.
 * DOMPurify returns its input UNCHANGED when it isn't supported, so callers
 * must treat undefined as "refuse", never as "pass through".
 */
export function purifier(): DOMPurify | undefined {
  if (instance === undefined) {
    const win = domWindow();
    if (win === undefined) return undefined;
    instance = createDOMPurify(win);
  }
  return instance.isSupported ? instance : undefined;
}
