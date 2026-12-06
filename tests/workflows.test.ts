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
  it("are the four expected workflows", () => {
    expect(workflowFiles.sort()).toEqual([
      "ci.yml",
      "release.yml",
      "scorecard.yml",
      "security.yml",
    ]);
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
      expect.stringContaining("publish outside the npm-publish environment"),
    );
    expect(problems).toContainEqual(
      expect.stringContaining("id-token: write outside the npm-publish environment"),
    );
  });

  it("id-token: write in scorecard.yml on a job that does not run Scorecard", () => {
    const problems = checkBroken(
      "scorecard.yml",
      /\n {6}- name: Run analysis\n(?: {8}.*\n)+/,
      "\n",
    );
    expect(problems).toContainEqual(
      expect.stringContaining("id-token: write outside the npm-publish environment"),
    );
  });

  it("a Scorecard job with a step the Scorecard API would reject", () => {
    const problems = checkBroken(
      "scorecard.yml",
      "      - name: Upload the SARIF file\n",
      "      - run: echo hi\n      - name: Upload the SARIF file\n",
    );
    expect(problems).toContainEqual(expect.stringContaining("not on the API's allowed list"));
  });

  it("a Scorecard job with job-level env", () => {
    const problems = checkBroken(
      "scorecard.yml",
      "    timeout-minutes: 15\n",
      "    timeout-minutes: 15\n    env:\n      FOO: bar\n",
    );
    expect(problems).toContainEqual(expect.stringContaining("Scorecard job must not set env"));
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

const SHA = "0123456789abcdef0123456789abcdef01234567";

describe("broken copies: injection sinks, pins and runners", () => {
  it("an expression inside an action's script input", () => {
    const problems = checkBroken(
      "ci.yml",
      "      - name: Install (exactly the lockfile)\n",
      `      - uses: actions/github-script@${SHA} # v8.0.0\n        with:\n          script: console.log("\${{ github.event.issue.title }}")\n      - name: Install (exactly the lockfile)\n`,
    );
    expect(problems).toContainEqual(expect.stringContaining("expression inside with.script"));
  });

  it.each(["working-directory", "shell"])("an expression in a step's %s", (key) => {
    const problems = checkBroken(
      "ci.yml",
      "        run: npm ci\n",
      `        run: npm ci\n        ${key}: \${{ github.head_ref }}\n`,
    );
    expect(problems).toContainEqual(expect.stringContaining(`expression inside ${key}`));
  });

  it("a local action (its code would come from the pull request)", () => {
    const problems = checkBroken(
      "ci.yml",
      /actions\/setup-node@\S+ # v7\.2\.0/,
      "./.github/actions/setup",
    );
    expect(problems).toContainEqual(expect.stringContaining("local action"));
  });

  it("a SHA without its version comment", () => {
    const problems = checkBroken(
      "ci.yml",
      "@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
      "@3d3c42e5aac5ba805825da76410c181273ba90b1",
    );
    expect(problems).toContainEqual(expect.stringContaining("no # vX version comment"));
  });

  it("a container image by tag in an *_IMAGE variable", () => {
    const problems = checkBroken(
      "security.yml",
      /semgrep\/semgrep@sha256:[0-9a-f]{64}/,
      "semgrep/semgrep:latest",
    );
    expect(problems).toContainEqual(expect.stringContaining("image not pinned by digest"));
  });

  it("a job container or service image by tag", () => {
    const problems = checkBroken(
      "ci.yml",
      "    timeout-minutes: 30\n",
      "    timeout-minutes: 30\n    container: node:24\n    services:\n      db:\n        image: postgres:17\n",
    );
    expect(problems.filter((p) => p.includes("image not pinned by digest"))).toHaveLength(2);
  });

  it("a runner that isn't GitHub-hosted Linux", () => {
    const problems = checkBroken("ci.yml", "runs-on: ubuntu-24.04", "runs-on: self-hosted");
    expect(problems).toContainEqual(expect.stringContaining("not a GitHub-hosted Linux runner"));
  });

  it("a workflow_dispatch input that takes text (e.g. a URL to scan)", () => {
    const problems = checkBroken(
      "security.yml",
      "  workflow_dispatch:\n",
      "  workflow_dispatch:\n    inputs:\n      target:\n        type: string\n",
    );
    expect(problems).toContainEqual(expect.stringContaining("input target must be boolean"));
  });

  it("PR runs that are not cancelled when outdated", () => {
    const problems = checkBroken(
      "ci.yml",
      "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
      "cancel-in-progress: false",
    );
    expect(problems).toContainEqual(expect.stringContaining("cancel-in-progress"));
  });

  it("a release that can be cancelled halfway", () => {
    const problems = checkBroken(
      "release.yml",
      "cancel-in-progress: false",
      "cancel-in-progress: true",
    );
    expect(problems).toContainEqual(expect.stringContaining("cancel-in-progress"));
  });

  it.each(["${{ toJSON(secrets) }}", "${{ secrets['NPM_TOKEN'] }}"])(
    "a repository secret written as %s",
    (expression) => {
      const problems = checkBroken(
        "release.yml",
        "      - name: Publish (provenance via trusted publishing)\n",
        `      - name: Publish (provenance via trusted publishing)\n        env:\n          ALL: "${expression}"\n`,
      );
      expect(problems).toContainEqual(expect.stringContaining("repository secret"));
    },
  );
});

describe("broken copies: publishing", () => {
  it.each([
    "pnpm publish",
    "yarn npm publish",
    "npx changeset publish # --dry-run",
    "npm publish ./x.tgz && echo --dry-run",
  ])("%s outside the npm-publish environment", (command) => {
    const problems = checkBroken("ci.yml", "run: npm ci", `run: ${command}`);
    expect(problems).toContainEqual(
      expect.stringContaining("publish outside the npm-publish environment"),
    );
  });

  it("a publishing action outside the npm-publish environment", () => {
    const problems = checkBroken(
      "ci.yml",
      "      - name: Install (exactly the lockfile)\n",
      `      - uses: changesets/action@${SHA} # v1.5.3\n      - name: Install (exactly the lockfile)\n`,
    );
    expect(problems).toContainEqual(
      expect.stringContaining("publish outside the npm-publish environment"),
    );
  });

  it("a publish job that can run from a branch", () => {
    const problems = checkBroken("release.yml", / {4}if: >-\n(?: {6}.*\n)+/, "");
    expect(problems).toContainEqual(expect.stringContaining("only on a v* tag"));
  });

  it("a manual release that publishes unless told otherwise", () => {
    const problems = checkBroken("release.yml", "default: true", "default: false");
    expect(problems).toContainEqual(expect.stringContaining("dry_run must default to true"));
  });

  it.each([
    [
      "a checkout",
      `      - uses: actions/checkout@${SHA} # v7.0.1\n        with:\n          persist-credentials: false\n`,
    ],
    ["an npm install", "      - run: npm ci\n"],
  ])("a publish job that runs project code (%s)", (_label, step) => {
    const problems = checkBroken(
      "release.yml",
      "      - name: Check the tarballs and npm\n",
      `${step}      - name: Check the tarballs and npm\n`,
    );
    expect(problems).toContainEqual(expect.stringContaining("must not check out or install"));
  });
});

describe("scanner configs: more broken copies", () => {
  it.each([
    ["regexes", "[[allowlists]]\nregexes = ['''ghp_.*''']\n"],
    ["stopwords", "[[allowlists]]\nstopwords = ['''token''']\n"],
    ["commits", "[[allowlists]]\ncommits = ['''abc123''']\n"],
  ])("a gitleaks allowlist by %s", (key, extra) => {
    const text = `${readFileSync(join(root, ".gitleaks.toml"), "utf8")}\n${extra}`;
    expect(checkGitleaksConfig(text)).toContainEqual(expect.stringContaining(key));
  });

  it("a gitleaks allowlist path that climbs out of a fixture folder", () => {
    const text = `${readFileSync(join(root, ".gitleaks.toml"), "utf8")}\n[[allowlists]]\npaths = ['''examples/../packages/core/src/''']\n`;
    expect(checkGitleaksConfig(text)).toContainEqual(expect.stringContaining(".."));
  });
});
