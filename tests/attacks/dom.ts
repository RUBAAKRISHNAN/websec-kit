import { JSDOM } from "jsdom";

/**
 * Everything in an HTML page that could run script: <script> elements,
 * on* event-handler attributes, and javascript: URLs. Parsed the way a
 * browser would (jsdom), scripts NOT executed.
 */
export function executableContent(html: string): string[] {
  const { document } = new JSDOM(html).window;
  const found: string[] = [];
  for (const el of document.querySelectorAll("*")) {
    if (el.tagName.toLowerCase() === "script") found.push("<script>");
    for (const attr of el.attributes) {
      if (attr.name.toLowerCase().startsWith("on")) found.push(`${attr.name}=`);
      if (/^\s*javascript:/i.test(attr.value)) found.push(`${attr.name}=javascript:`);
    }
  }
  return found;
}
