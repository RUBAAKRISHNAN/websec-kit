import { isCode, type ScanContext } from "../files";
import { result, type CheckResult, type Finding } from "../types";

/** Packages that provide each protection. websec-kit provides all of them. */
const PROVIDERS = {
  headers: ["helmet"],
  rateLimit: ["express-rate-limit", "rate-limiter-flexible", "express-slow-down"],
  csrf: ["csrf-csrf", "csurf", "lusca", "tiny-csrf", "csrf-sync"],
};

export function checkProtections(ctx: ScanContext): CheckResult {
  const deps = { ...ctx.packageJson?.devDependencies, ...ctx.packageJson?.dependencies };
  if (!("express" in deps)) {
    return result(
      [],
      [{ id: "protections", reason: "not an Express project (express is not in package.json)" }],
    );
  }
  const code = ctx.files
    .filter((f) => isCode(f.path))
    .map((f) => f.text)
    .join("\n");
  // Being installed is not enough: the package must be imported somewhere
  // (import ... from "x", import "x", import("x"), require("x"); subpaths count).
  const uses = (name: string) =>
    new RegExp(
      `(?:\\bfrom|\\bimport\\s*\\(?|\\brequire\\s*\\()\\s*["']${name.replaceAll(".", "\\.")}(?:/[^"']*)?["']`,
    ).test(code);
  // websec-kit must also be mounted: websec(...) or websec.protect(...).
  if (uses("websec-kit") && /\bwebsec(?:\.protect)?\s*\(/.test(code)) return result();

  const findings: Finding[] = [];
  if (!PROVIDERS.headers.some(uses)) {
    findings.push({
      id: "missing-security-headers",
      severity: "high",
      title: "No security headers middleware",
      detail:
        "Without CSP, HSTS, nosniff and frame protection, XSS and clickjacking are easier to exploit.",
      fix: "Run `websec init` (or add helmet) and app.use() it before your routes.",
    });
  }
  if (!PROVIDERS.rateLimit.some(uses)) {
    findings.push({
      id: "missing-rate-limit",
      severity: "medium",
      title: "No rate limiting",
      detail: "Login and signup routes can be brute-forced at full speed.",
      fix: "Use websec-kit (global limit plus security.authLimiter() on auth routes), or express-rate-limit.",
    });
  }
  if (!PROVIDERS.csrf.some(uses)) {
    findings.push({
      id: "missing-csrf",
      severity: "high",
      title: "No CSRF protection",
      detail:
        "With cookie sessions, another site can submit forms to your app as the logged-in user.",
      fix: "Use websec-kit's CSRF protection (on by default), or csrf-csrf.",
    });
  }
  return result(findings);
}
