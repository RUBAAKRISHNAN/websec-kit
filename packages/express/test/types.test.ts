import type { WebsecUserConfig as CoreUserConfig } from "@websec-kit/core";
import { describe, expect, expectTypeOf, it } from "vitest";
import { websec, type WebsecUserConfig } from "../src/index";

describe("exported WebsecUserConfig type", () => {
  it("is the config type websec() accepts", () => {
    // Checked by tsc (npm run typecheck): the export is core's type, and websec() takes it.
    expectTypeOf<WebsecUserConfig>().toEqualTypeOf<CoreUserConfig>();
    expectTypeOf<Parameters<typeof websec>[0]>().toEqualTypeOf<WebsecUserConfig | undefined>();
    const config = { cors: { origins: ["https://app.example.com"] } } satisfies WebsecUserConfig;
    expect(config.cors.origins).toHaveLength(1);
  });
});
