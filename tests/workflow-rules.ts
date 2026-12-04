import { parseDocument } from "yaml";

/*
 * The project's rules for GitHub Actions workflow files, as a checker that
 * returns every violation it finds (an empty list means the file is fine).
 * tests/workflows.test.ts runs it on every real workflow and on deliberately
 * broken copies, so a weakened rule here would also be caught.
 */

type Obj = Record<string, unknown>;
const isObj = (value: unknown): value is Obj =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

/** A full 40-character commit SHA after the @ (a tag or branch can be moved). */
const PINNED_ACTION = /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/;
/** A container image pinned by digest. */
const PINNED_IMAGE = /^docker:\/\/[^@\s]+@sha256:[0-9a-f]{64}$/;

export interface WorkflowInfo {
  /** File name, e.g. "release.yml": some rules apply to one workflow only. */
  name: string;
  text: string;
}

/** Every rule violation in one workflow file, as readable messages. */
export function checkWorkflow({ name, text }: WorkflowInfo): string[] {
  const problems: string[] = [];
  const doc = parseDocument(text);
  if (doc.errors.length > 0) {
    // (One broken spot causes many follow-on errors; the first one is the cause.)
    return [`${name}: YAML does not parse: ${doc.errors[0]?.message ?? ""}`];
  }
  const workflow: unknown = doc.toJS();
  if (!isObj(workflow)) return [`${name}: not a workflow (no top-level mapping)`];

  // Triggers. pull_request_target runs fork code with secrets: never, anywhere.
  if (text.includes("pull_request_target")) problems.push(`${name}: uses pull_request_target`);
  const on = workflow["on"];
  const triggers = isObj(on) ? Object.keys(on) : typeof on === "string" ? [on] : asArray(on);
  if (triggers.includes("schedule") && name !== "security.yml") {
    problems.push(`${name}: schedule is only for the weekly security scan`);
  }
  if (name === "release.yml") {
    const allowed = new Set(["push", "workflow_dispatch"]);
    for (const trigger of triggers) {
      if (typeof trigger !== "string" || !allowed.has(trigger)) {
        problems.push(`${name}: trigger ${String(trigger)} is not allowed for releases`);
      }
    }
  }

  // Least privilege at the top.
  const permissions = workflow["permissions"];
  if (!isObj(permissions)) {
    problems.push(`${name}: no top-level permissions`);
  } else if (JSON.stringify(permissions) !== JSON.stringify({ contents: "read" })) {
    problems.push(`${name}: top-level permissions must be exactly { contents: read }`);
  }
  if (!isObj(workflow["concurrency"])) problems.push(`${name}: no concurrency group`);

  // Secrets are not used anywhere (OIDC instead of tokens).
  if (/\$\{\{\s*secrets\./.test(text)) problems.push(`${name}: references a repository secret`);

  const jobs = workflow["jobs"];
  if (!isObj(jobs)) return [...problems, `${name}: no jobs`];

  // Checkout steps in file order, to match the "# needs credentials:" comments.
  const checkoutLines = text
    .split("\n")
    .map((line, index) => ({ line, index }))
    .filter(({ line }) => /^\s*-?\s*uses:\s*actions\/checkout@/.test(line));
  const lines = text.split("\n");
  let checkoutIndex = 0;

  for (const [jobId, job] of Object.entries(jobs)) {
    const where = `${name} job ${jobId}`;
    if (!isObj(job)) {
      problems.push(`${where}: not a mapping`);
      continue;
    }
    if (job["timeout-minutes"] === undefined) problems.push(`${where}: no timeout-minutes`);

    const jobPermissions = job["permissions"];
    const environment = job["environment"];
    const environmentName = isObj(environment) ? environment["name"] : environment;
    if (isObj(jobPermissions) && jobPermissions["id-token"] === "write") {
      if (environmentName !== "npm-publish") {
        problems.push(`${where}: id-token: write outside the npm-publish environment`);
      }
    }
    if (typeof job["uses"] === "string" && !PINNED_ACTION.test(job["uses"])) {
      problems.push(`${where}: reusable workflow not pinned to a commit SHA: ${job["uses"]}`);
    }

    for (const [stepIndex, step] of asArray(job["steps"]).entries()) {
      const at = `${where} step ${String(stepIndex + 1)}`;
      if (!isObj(step)) continue;
      const uses = step["uses"];
      if (typeof uses === "string") {
        const pinned = uses.startsWith("./") || PINNED_ACTION.test(uses) || PINNED_IMAGE.test(uses);
        if (!pinned) problems.push(`${at}: not pinned to a full commit SHA: ${uses}`);
        if (uses.startsWith("actions/checkout@")) {
          const withs = step["with"];
          const persists = !isObj(withs) || withs["persist-credentials"] !== false;
          const sourceLine = checkoutLines[checkoutIndex]?.index ?? -1;
          checkoutIndex += 1;
          const above = lines.slice(Math.max(0, sourceLine - 3), Math.max(0, sourceLine));
          const exempt = above.some((l) => /#\s*needs credentials:/.test(l));
          if (persists && !exempt) {
            problems.push(`${at}: checkout without persist-credentials: false`);
          }
        }
      }
      const run = step["run"];
      if (typeof run === "string") {
        // All values go through env: and are quoted. Any ${{ }} inside a
        // script is a script-injection risk (event data, branch names, inputs).
        if (run.includes("${{")) problems.push(`${at}: a \${{ }} expression inside run:`);
        if (/\bnpm publish\b(?![^\n]*--dry-run)/.test(run) && environmentName !== "npm-publish") {
          problems.push(`${at}: npm publish outside the npm-publish environment`);
        }
      }
    }
  }
  return problems;
}

/** .gitleaks.toml: any allowlisted path must be a demo or test fixture path. */
export function checkGitleaksConfig(text: string): string[] {
  const problems: string[] = [];
  if (!/^\s*useDefault\s*=\s*true\s*$/m.test(text)) problems.push("gitleaks: useDefault is off");
  if (/disabledRules/.test(text)) problems.push("gitleaks: built-in rules are disabled");
  for (const block of text.matchAll(/paths\s*=\s*\[([\s\S]*?)\]/g)) {
    for (const entry of (block[1] ?? "").matchAll(/'''(.*?)'''|"(.*?)"/g)) {
      const path = entry[1] ?? entry[2] ?? "";
      if (!/^\^?(examples\/|tests\/fixtures\/|packages\/[\w-]+\/test\/fixtures\/)/.test(path)) {
        problems.push(`gitleaks: allowlisted path outside demo/test fixtures: ${path}`);
      }
    }
  }
  return problems;
}

/** .semgrepignore: only build output and the deliberately vulnerable demo. */
export function checkSemgrepIgnore(text: string): string[] {
  const allowed = new Set(["node_modules/", "dist/", "coverage/", "examples/vulnerable-app/"]);
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"))
    .filter((line) => !allowed.has(line) && !/^tests\/attacks\/[\w.-]+\.ts$/.test(line))
    .map((line) => `semgrep: excludes more than allowed: ${line}`);
}
