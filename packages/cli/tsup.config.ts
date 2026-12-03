import { defineConfig } from "tsup";

// The CLI is an executable, not a library: ESM only, with a shebang so
// `npx websec` can run it directly.
export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm"],
  sourcemap: true,
  clean: true,
  target: "node22",
  banner: { js: "#!/usr/bin/env node" },
});
