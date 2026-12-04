import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { VERSION } from "../src/version";
import { pkg, project } from "./helpers";

/*
 * Runs the BUILT executable (dist/index.js) the way `npx websec` would.
 * `npm run check` builds first; without a build these tests are skipped.
 */
const bin = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const websec = (...args: string[]) =>
  spawnSync(process.execPath, [bin, ...args], {
    encoding: "utf8",
    env: { ...process.env, NO_COLOR: "1" },
  });

describe.skipIf(!existsSync(bin))("built websec executable", () => {
  it("prints its version and help", () => {
    const version = websec("--version");
    expect(version.status).toBe(0);
    expect(version.stdout.trim()).toBe(VERSION);
    expect(websec("--help").stdout).toMatch(/Usage: websec/);
  });

  it("returns audit exit codes to the shell", () => {
    const clean = project({
      "package.json": pkg({
        dependencies: { express: "5", "websec-kit": VERSION },
        scripts: { start: "NODE_ENV=production node app.js" },
      }),
      ".gitignore": ".env\n",
      "app.js": 'const { websec } = require("websec-kit");\napp.use(websec());\n',
    });
    expect(websec("audit", "--dir", clean, "--json", "--fail-under", "90").status).toBe(0);
    const insecure = project({
      "package.json": pkg({ dependencies: { express: "5" } }),
      "a.js": "eval(x)",
    });
    const failing = websec("audit", "--dir", insecure, "--fail-under", "90");
    expect(failing.status).toBe(1);
    expect(failing.stdout).toMatch(/Score: \d+\/100/);
    expect(websec("nope").status).toBe(2);
  });
});
