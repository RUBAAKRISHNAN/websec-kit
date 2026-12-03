import createDOMPurify, { type DOMPurify } from "dompurify";
import { JSDOM } from "jsdom";

/*
 * Our OWN DOMPurify instance on a private jsdom window, created the first
 * time a value with markup is sanitized (never at import).
 *
 * DOMPurify keeps config (setConfig) and hooks (addHook) per instance.
 * Using the shared default instance would let any other code in the
 * process, such as a library calling setConfig({ ADD_ATTR: ["onclick"] }),
 * silently widen what our sanitizer allows. A private instance can't be
 * reached from outside this module.
 */
let instance: DOMPurify | undefined;

export function purifier(): DOMPurify {
  instance ??= createDOMPurify(new JSDOM("<!DOCTYPE html>").window);
  // DOMPurify returns its input UNCHANGED when it isn't supported; never allow that.
  if (!instance.isSupported) throw new Error("DOMPurify is not supported in this environment.");
  return instance;
}
