import { fileURLToPath } from "node:url";
import { defineConfig, type Options } from "tsup";

/*
 * Two builds of the same source:
 * - dist/index.*   for Node (SSR, tests): may create a private jsdom window.
 * - dist/browser.* for browsers and bundlers: uses the page's window, and
 *   never imports jsdom. package.json "exports" picks one with the "node"
 *   condition.
 * The only difference is which ./env/window file is bundled in.
 */
const browserWindow = fileURLToPath(new URL("./src/env/window.browser.ts", import.meta.url));

const shared: Options = {
  format: ["esm", "cjs"],
  // No source maps: they would point at src/, which is not published,
  // and embed local paths.
  sourcemap: false,
  // `npm run build` empties dist first; the two builds run in parallel, so
  // neither may clean the folder itself.
  clean: false,
  // Browser code: modern syntax every current browser supports.
  target: "es2022",
};

export default defineConfig([
  {
    ...shared,
    entry: { index: "src/index.ts" },
    // tsup 8 sets the "baseUrl" option internally when it builds .d.ts files.
    // TypeScript 6 deprecates baseUrl, so we acknowledge the deprecation here
    // until tsup ships a release that no longer sets it.
    dts: { compilerOptions: { ignoreDeprecations: "6.0" } },
  },
  {
    ...shared,
    entry: { browser: "src/index.ts" },
    esbuildPlugins: [
      {
        name: "browser-window",
        setup(build) {
          build.onResolve({ filter: /^\.\/env\/window$/ }, () => ({ path: browserWindow }));
        },
      },
    ],
  },
]);
