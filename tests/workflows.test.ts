import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { checkGitleaksConfig, checkSemgrepIgnore, checkWorkflow } from "./workflow-rules";

/*
 * Rules for every GitHub Actions workflow (see docs/ci-security.md). The real
 * files must pass, and deliberately broken copies (written to a temp folder,
 * never to .github/) must fail, which proves each rule is actually checked.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const workflowDir = join(root, ".github", "workflows");
const read = (name: string) => readFileSync(join(workflowDir, name), "utf8");
const workflowFiles = readdirSync(workflowDir).filter((f) => /\.ya?ml$/.test(f));

describe("the real workflow files", () => {
  it("are the three expected workflows", () => {
    expect(workflowFiles.sort()).toEqual(["ci.yml", "release.yml", "security.yml"]);
  });

  it.each(workflowFiles)("%s follows every rule", (name) => {
    expect(checkWorkflow({ name, text: read(name) })).toEqual([]);
  });

  it("the gitleaks config allowlists nothing outside demo or test fixtures", () => {
    expect(checkGitleaksConfig(readFileSync(join(root, ".gitleaks.toml"), "utf8"))).toEqual([]);
  });

  it("Semgrep skips only build output and the vulnerable demo", () => {
    expect(checkSemgrepIgnore(readFileSync(join(root, ".semgrepignore"), "utf8"))).toEqual([]);
  });

  it("the release publish job needs the npm-publish environment and can't run from a branch", () => {
    const text = read("release.yml");
    expect(text).toMatch(/environment: npm-publish/);
    expect(text).toMatch(/startsWith\(github\.ref, 'refs\/tags\/v'\)/);
    expect(text).toMatch(/dry_run:[\s\S]*?default: true/);
  });
});

/** Writes a broken copy to a temp folder, reads it back, and checks it. */
const temp = mkdtempSync(join(tmpdir(), "websec-workflows-"));
afterAll(() => {
  rmSync(temp, { recursive: true, force: true });
});
function checkBroken(name: string, search: string | RegExp, replacement: string): string[] {
  const original = read(name);
  const broken = original.replace(search, replacement);
  expect(broken, "the mutation must change the file").not.toBe(original);
  const file = join(temp, `${String(Math.random()).slice(2)}-${name}`);
  writeFileSync(file, broken);
  return checkWorkflow({ name, text: readFileSync(file, "utf8") });
}

describe("broken copies are caught (temp folder only)", () => {
  it("YAML that doesn't parse", () => {
    expect(checkBroken("ci.yml", "jobs:", "jobs: [unclosed")).toEqual([
      expect.stringContaining("YAML does not parse"),
    ]);
  });

  it("an action pinned to a tag instead of a SHA", () => {
    const problems = checkBroken(
      "ci.yml",
      "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
      "actions/checkout@v7",
    );
    expect(problems).toContainEqual(expect.stringContaining("not pinned to a full commit SHA"));
  });

  it("an action pinned to a short SHA", () => {
    const problems = checkBroken(
      "security.yml",
      "github/codeql-action/init@915412ff23e8b7659517e607487dbeae018f2934",
      "github/codeql-action/init@915412f",
    );
    expect(problems).toContainEqual(expect.stringContaining("not pinned to a full commit SHA"));
  });

  it("no top-level permissions", () => {
    const problems = checkBroken("ci.yml", "permissions:\n  contents: read\n", "");
    expect(problems).toContainEqual(expect.stringContaining("no top-level permissions"));
  });

  it("broader top-level permissions", () => {
    const problems = checkBroken(
      "ci.yml",
      "permissions:\n  contents: read",
      "permissions: write-all",
    );
    expect(problems).toContainEqual(expect.stringContaining("top-level permissions"));
  });

  it("pull_request_target", () => {
    const problems = checkBroken("ci.yml", "  pull_request:\n", "  pull_request_target:\n");
    expect(problems).toContainEqual(expect.stringContaining("pull_request_target"));
  });

  it.each([
    "${{ github.event.pull_request.title }}",
    "${{ github.head_ref }}",
    "${{ inputs.dry_run }}",
    "${{ github.event.issue.body }}",
  ])("a user-controlled expression inside run: %s", (expression) => {
    const problems = checkBroken("ci.yml", "run: npm ci", `run: echo "${expression}" && npm ci`);
    expect(problems).toContainEqual(expect.stringContaining("expression inside run:"));
  });

  it("a job without timeout-minutes", () => {
    const problems = checkBroken("ci.yml", "    timeout-minutes: 30\n", "");
    expect(problems).toContainEqual(expect.stringContaining("no timeout-minutes"));
  });

  it("a checkout that keeps the credentials", () => {
    const problems = checkBroken(
      "ci.yml",
      "persist-credentials: false",
      "persist-credentials: true",
    );
    expect(problems).toContainEqual(expect.stringContaining("persist-credentials: false"));
  });

  it("a checkout without the option at all", () => {
    const problems = checkBroken(
      "ci.yml",
      /(actions\/checkout@\S+ # v7\.0\.1)\n\s+with:\n\s+persist-credentials: false\n/,
      "$1\n",
    );
    expect(problems).toContainEqual(expect.stringContaining("persist-credentials: false"));
  });

  it("...unless a comment says why the job needs credentials", () => {
    const search =
      /( +)- uses: (actions\/checkout@\S+ # v7\.0\.1)\n\s+with:\n\s+persist-credentials: false\n/;
    const replacement = "$1# needs credentials: (test only) pushes a tag\n$1- uses: $2\n";
    // The mutation really keeps the checkout and really drops the option...
    const mutated = read("ci.yml").replace(search, replacement);
    expect(mutated).toMatch(/# needs credentials:[^\n]*\n\s+- uses: actions\/checkout@/);
    expect(mutated).not.toContain("persist-credentials");
    // ...and the commented exemption is accepted.
    expect(checkBroken("ci.yml", search, replacement)).toEqual([]);
  });

  it("a release that can publish without the npm-publish environment", () => {
    const problems = checkBroken("release.yml", "    environment: npm-publish\n", "");
    expect(problems).toContainEqual(
      expect.stringContaining("npm publish outside the npm-publish environment"),
    );
    expect(problems).toContainEqual(
      expect.stringContaining("id-token: write outside the npm-publish environment"),
    );
  });

  it("a release triggered by pull requests", () => {
    const problems = checkBroken(
      "release.yml",
      "  workflow_dispatch:",
      "  pull_request:\n  workflow_dispatch:",
    );
    expect(problems).toContainEqual(expect.stringContaining("not allowed for releases"));
  });

  it("a repository secret", () => {
    const problems = checkBroken(
      "release.yml",
      "      - name: Publish (provenance via trusted publishing)\n",
      "      - name: Publish (provenance via trusted publishing)\n        env:\n          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n",
    );
    expect(problems).toContainEqual(expect.stringContaining("repository secret"));
  });

  it("a schedule outside the security workflow", () => {
    const problems = checkBroken(
      "ci.yml",
      "  workflow_dispatch:\n",
      '  workflow_dispatch:\n  schedule:\n    - cron: "0 0 * * 0"\n',
    );
    expect(problems).toContainEqual(expect.stringContaining("schedule"));
  });

  it("a missing concurrency group", () => {
    const problems = checkBroken("ci.yml", /concurrency:\n(?: .*\n)+/, "");
    expect(problems).toContainEqual(expect.stringContaining("no concurrency group"));
  });
});

describe("scanner configs: broken copies are caught", () => {
  it("a gitleaks allowlist for library code", () => {
    const text = `${readFileSync(join(root, ".gitleaks.toml"), "utf8")}\n[[allowlists]]\npaths = ['''packages/express/src/''']\n`;
    expect(checkGitleaksConfig(text)).toEqual([
      expect.stringContaining("outside demo/test fixtures"),
    ]);
  });

  it("a gitleaks allowlist for one demo file is accepted", () => {
    const text = `${readFileSync(join(root, ".gitleaks.toml"), "utf8")}\n[[allowlists]]\npaths = ['''examples/shared/seed\\.js''']\n`;
    expect(checkGitleaksConfig(text)).toEqual([]);
  });

  it("gitleaks built-in rules turned off", () => {
    expect(checkGitleaksConfig("[extend]\nuseDefault = false\n")).toEqual([
      expect.stringContaining("useDefault is off"),
    ]);
  });

  it("Semgrep excluding the protected app or library code", () => {
    const text = `${readFileSync(join(root, ".semgrepignore"), "utf8")}\nexamples/protected-app/\npackages/\n`;
    expect(checkSemgrepIgnore(text)).toHaveLength(2);
  });
});
