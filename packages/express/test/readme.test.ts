import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import request from "supertest";
import type { Express } from "express";
import { afterAll, describe, expect, it } from "vitest";

/*
 * Runs the README's minimal example for real, so the documented code can't
 * drift from the actual API. Two small, mechanical changes only:
 * - "websec-kit" is pointed at this package's source,
 * - app.listen(3000) becomes an export, so supertest can call the app.
 */
const here = fileURLToPath(new URL(".", import.meta.url));
const readme = readFileSync(join(here, "..", "README.md"), "utf8");
const section =
  /<!-- readme-example: start -->\s*```js\n([\s\S]*?)```\s*<!-- readme-example: end -->/.exec(
    readme,
  );
const example = section?.[1] ?? "";

const tmp = mkdtempSync(join(here, ".readme-"));
afterAll(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe("README example", () => {
  it("exists and uses the public import", () => {
    expect(example).toContain('from "websec-kit"');
    expect(example).toContain("app.listen(3000);");
  });

  it("runs and protects the routes it shows", async () => {
    const source = pathToFileURL(join(here, "..", "src", "index.ts")).href;
    const code = example
      .replace('from "websec-kit"', `from ${JSON.stringify(source)}`)
      .replace("app.listen(3000);", "export { app };");
    const file = join(tmp, "example.ts");
    writeFileSync(file, code);

    // Development mode, as the README says to run it locally.
    const previous = process.env["NODE_ENV"];
    process.env["NODE_ENV"] = "development";
    const warn = console.warn;
    console.warn = () => undefined; // temporary-secret warnings are expected here
    let app: Express;
    try {
      ({ app } = (await import(pathToFileURL(file).href)) as { app: Express });
    } finally {
      console.warn = warn;
      process.env["NODE_ENV"] = previous;
    }

    const agent = request.agent(app);
    expect(
      (await agent.post("/login").send({ email: "a@b.co", password: "long enough" })).status,
    ).toBe(403);

    const tokenRes = await agent.get("/csrf-token");
    const token = (tokenRes.body as { csrfToken: string }).csrfToken;
    const bad = await agent
      .post("/login")
      .set("x-csrf-token", token)
      .send({ email: "nope", password: "x" });
    expect(bad.status).toBe(400);
    const good = await agent
      .post("/login")
      .set("x-csrf-token", token)
      .send({ email: "a@b.co", password: "long enough" });
    expect(good.status).toBe(200);
    expect(good.body).toEqual({ welcome: "a@b.co" });
    expect((await agent.get("/nope")).status).toBe(404);
  });
});
