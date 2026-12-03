import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, describe, expect, it, vi } from "vitest";

/*
 * Runs the README's example exactly as written (only the package import is
 * pointed at this package's source) and checks each printed line against
 * the "// result" comments in the README.
 */
const here = fileURLToPath(new URL(".", import.meta.url));
const readme = readFileSync(join(here, "..", "README.md"), "utf8");
const example =
  /<!-- readme-example: start -->\s*```js\n([\s\S]*?)```\s*<!-- readme-example: end -->/.exec(
    readme,
  )?.[1] ?? "";

const tmp = mkdtempSync(join(here, ".readme-"));
afterAll(() => {
  rmSync(tmp, { recursive: true, force: true });
});

/** The values the README says each console.log prints. */
function documentedOutputs(code: string): string[] {
  const lines = code.split("\n");
  const outputs: string[] = [];
  lines.forEach((line, i) => {
    if (!line.startsWith("console.log(")) return;
    const sameLine = /\/\/ (.*)$/.exec(line)?.[1];
    const nextLine = /^\/\/ (.*)$/.exec(lines[i + 1] ?? "")?.[1];
    outputs.push((sameLine ?? nextLine ?? "").trim());
  });
  return outputs;
}

describe("README example", () => {
  it("prints what the README says it prints", async () => {
    expect(example).toContain('from "@websec-kit/frontend"');
    const source = pathToFileURL(join(here, "..", "src", "index.ts")).href;
    const file = join(tmp, "example.ts");
    writeFileSync(
      file,
      example.replace('from "@websec-kit/frontend"', `from ${JSON.stringify(source)}`),
    );

    const printed: string[] = [];
    const log = vi.spyOn(console, "log").mockImplementation((value: unknown) => {
      printed.push(
        typeof value === "string"
          ? value
          : // Node prints objects like { a: 'b' }; reproduce that shape for comparison.
            `{ ${Object.entries(value as Record<string, string>)
              .map(([k, v]) => `${k}: '${v}'`)
              .join(", ")} }`,
      );
    });
    try {
      await import(pathToFileURL(file).href);
    } finally {
      log.mockRestore();
    }
    expect(printed).toEqual(documentedOutputs(example));
  });
});
