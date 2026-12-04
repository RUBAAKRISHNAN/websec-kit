import { describe, expect, it } from "vitest";
import { defaults, resolveConfig, type WebsecUserConfig } from "../src/index";
import { catchConfigError, prodEnv } from "./helpers";

/*
 * cookies.enabled, access.enabled and validation.enabled were accepted but
 * never switched anything off. They were removed in 0.1.0; passing one must
 * fail with a message that says so, not be silently ignored.
 */
describe("removed options", () => {
  it("are gone from the defaults", () => {
    expect(Object.hasOwn(defaults.cookies, "enabled")).toBe(false);
    expect(Object.hasOwn(defaults.access, "enabled")).toBe(false);
    expect(Object.hasOwn(defaults.validation, "enabled")).toBe(false);
  });

  it.each(["cookies", "access", "validation"] as const)(
    "%s.enabled gives a clear 'removed' error",
    (section) => {
      // Cast: the type no longer has the key, which is the point; JS users can still pass it.
      const config = { [section]: { enabled: false } } as unknown as WebsecUserConfig;
      const error = catchConfigError(() => resolveConfig(config, { env: prodEnv }));
      expect(error.issues.map((issue) => issue.path)).toEqual([`${section}.enabled`]);
      expect(error.issues[0]?.message).toContain("was removed in 0.1.0");
      expect(error.message).toContain("never switched anything off");
    },
  );

  it("reports every removed option at once", () => {
    const config = {
      cookies: { enabled: true },
      validation: { enabled: true },
    } as unknown as WebsecUserConfig;
    const error = catchConfigError(() => resolveConfig(config, { env: prodEnv }));
    expect(error.issues.map((issue) => issue.path)).toEqual([
      "cookies.enabled",
      "validation.enabled",
    ]);
  });
});
