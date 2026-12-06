import { isNode, parseDocument } from "yaml";

/*
 * The project's rules for GitHub Actions workflow files, as a checker that
 * returns every violation it finds (an empty list means the file is fine).
 * tests/workflows.test.ts runs it on every real workflow and on deliberately
 * broken copies, so a weakened rule here would also be caught.
 *
 * It reads the parsed YAML (structure), plus the raw text only where YAML
 * drops information: comments (version tags after SHAs, the credentials
 * exemption) and expressions anywhere in the file (secrets).
 */

type Obj = Record<string, unknown>;
const isObj = (value: unknown): value is Obj =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

/** A full 40-character commit SHA after the @ (a tag or branch can be moved). */
const PINNED_ACTION = /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/;
/** A container image pinned by digest (docker:// in `uses:`, plain elsewhere). */
const PINNED_IMAGE = /^docker:\/\/[^@\s]+@sha256:[0-9a-f]{64}$/;
const IMAGE_DIGEST = /^[^@\s]+@sha256:[0-9a-f]{64}$/;
/** A pinned GitHub-hosted Ubuntu image (not -latest, not self-hosted). */
const LINUX_RUNNER = /^ubuntu-\d{2}\.\d{2}$/;
/** Any expression that reads the secrets context, in any spelling. */
const SECRETS_EXPRESSION = /\$\{\{[^}]*\bsecrets\b/;
/** Commands that publish a package (checked one shell command at a time). */
const PUBLISH_COMMAND =
  /\b(?:npm|pnpm)\s+publish\b|\byarn\s+(?:npm\s+)?publish\b|\bchangeset\s+publish\b/;
/** Actions that publish packages. */
const PUBLISH_ACTION = /^(?:changesets\/action|JS-DevTools\/npm-publish)@/i;
/** Steps that would run project or dependency code. */
const INSTALLS_CODE = /\b(?:npm|pnpm|yarn)\s+(?:ci|install|i|add|run|exec|test)\b|\bnpx\b/;
/** Workflows allowed a schedule: the weekly security scan and Scorecard. */
const SCHEDULED_WORKFLOWS = new Set(["security.yml", "scorecard.yml"]);
/**
 * The only actions the Scorecard API accepts in the job that publishes
 * results (https://github.com/ossf/scorecard-action#workflow-restrictions).
 */
const SCORECARD_ALLOWED_ACTION =
  /^(?:actions\/checkout|actions\/upload-artifact|github\/codeql-action\/upload-sarif|ossf\/scorecard-action|step-security\/harden-runner)@/;
/** The only cancel-in-progress allowed outside releases: cancel outdated PR runs. */
const CANCEL_PR_RUNS = "${{ github.event_name == 'pull_request' }}";

/** Removes shell comments, so "# --dry-run" can't disguise a real publish. */
const stripComments = (script: string): string =>
  script
    .split("\n")
    .map((line) => line.replace(/(^|\s)#.*$/, ""))
    .join("\n");

/** True if any single command in the script publishes for real. */
function publishesForReal(script: string): boolean {
  return stripComments(script)
    .split(/&&|\|\||[;|\n]/)
    .some((command) => PUBLISH_COMMAND.test(command) && !/(^|\s)--dry-run\b/.test(command));
}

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
  const lines = text.split("\n");
  /** The 0-based line where a YAML node starts (-1 if unknown). */
  const lineOf = (path: (string | number)[]): number => {
    const node: unknown = doc.getIn(path, true);
    const offset = isNode(node) ? node.range?.[0] : undefined;
    return offset === undefined ? -1 : text.slice(0, offset).split("\n").length - 1;
  };

  // Triggers. pull_request_target runs fork code with secrets: never, anywhere.
  if (text.includes("pull_request_target")) problems.push(`${name}: uses pull_request_target`);
  const on = workflow["on"];
  const triggers = isObj(on) ? Object.keys(on) : typeof on === "string" ? [on] : asArray(on);
  if (triggers.includes("schedule") && !SCHEDULED_WORKFLOWS.has(name)) {
    problems.push(`${name}: schedule is only for the weekly security and Scorecard scans`);
  }
  if (name === "release.yml") {
    const allowed = new Set(["push", "workflow_dispatch"]);
    for (const trigger of triggers) {
      if (typeof trigger !== "string" || !allowed.has(trigger)) {
        problems.push(`${name}: trigger ${String(trigger)} is not allowed for releases`);
      }
    }
  }
  // Manual runs take on/off switches only: never text such as a URL to scan.
  const dispatch = isObj(on) ? on["workflow_dispatch"] : undefined;
  const inputs = isObj(dispatch) && isObj(dispatch["inputs"]) ? dispatch["inputs"] : {};
  for (const [inputName, input] of Object.entries(inputs)) {
    if (!isObj(input) || input["type"] !== "boolean") {
      problems.push(`${name}: workflow_dispatch input ${inputName} must be boolean`);
    }
  }
  if (name === "release.yml") {
    const dryRun = inputs["dry_run"];
    if (!isObj(dryRun) || dryRun["default"] !== true) {
      problems.push(`${name}: dry_run must default to true (manual runs are dry runs)`);
    }
  }

  // Least privilege at the top.
  const permissions = workflow["permissions"];
  if (!isObj(permissions)) {
    problems.push(`${name}: no top-level permissions`);
  } else if (JSON.stringify(permissions) !== JSON.stringify({ contents: "read" })) {
    problems.push(`${name}: top-level permissions must be exactly { contents: read }`);
  }

  // Concurrency: outdated PR runs are cancelled; a release is never cancelled.
  const concurrency = workflow["concurrency"];
  if (!isObj(concurrency)) {
    problems.push(`${name}: no concurrency group`);
  } else {
    const expected = name === "release.yml" ? false : CANCEL_PR_RUNS;
    if (concurrency["cancel-in-progress"] !== expected) {
      problems.push(`${name}: cancel-in-progress must be ${String(expected)}`);
    }
  }

  // Secrets are not used anywhere (OIDC instead of tokens).
  if (SECRETS_EXPRESSION.test(text)) problems.push(`${name}: references a repository secret`);

  // Every SHA carries the version it was looked up from (Dependabot updates both).
  for (const [index, line] of lines.entries()) {
    if (/uses:\s*\S+@[0-9a-f]{40}/.test(line) && !/#\s*v\d/.test(line)) {
      problems.push(`${name} line ${String(index + 1)}: SHA with no # vX version comment`);
    }
  }

  const checkImage = (where: string, image: unknown) => {
    if (typeof image === "string" && !IMAGE_DIGEST.test(image)) {
      problems.push(`${where}: image not pinned by digest: ${image}`);
    }
  };
  const checkEnvImages = (where: string, env: unknown) => {
    if (!isObj(env)) return;
    for (const [key, value] of Object.entries(env)) {
      if (key.endsWith("_IMAGE")) checkImage(`${where} env ${key}`, value);
    }
  };
  checkEnvImages(name, workflow["env"]);

  const jobs = workflow["jobs"];
  if (!isObj(jobs)) return [...problems, `${name}: no jobs`];

  for (const [jobId, job] of Object.entries(jobs)) {
    const where = `${name} job ${jobId}`;
    if (!isObj(job)) {
      problems.push(`${where}: not a mapping`);
      continue;
    }
    if (job["timeout-minutes"] === undefined) problems.push(`${where}: no timeout-minutes`);
    const runsOn = job["runs-on"];
    if (typeof runsOn !== "string" || !LINUX_RUNNER.test(runsOn)) {
      problems.push(`${where}: not a GitHub-hosted Linux runner: ${JSON.stringify(runsOn)}`);
    }
    checkEnvImages(where, job["env"]);
    const container = job["container"];
    checkImage(`${where} container`, isObj(container) ? container["image"] : container);
    const services = isObj(job["services"]) ? job["services"] : {};
    for (const [serviceId, service] of Object.entries(services)) {
      checkImage(`${where} service ${serviceId}`, isObj(service) ? service["image"] : service);
    }

    const jobPermissions = job["permissions"];
    const environment = job["environment"];
    const environmentName = isObj(environment) ? environment["name"] : environment;
    const inPublishEnvironment = environmentName === "npm-publish";
    const steps = asArray(job["steps"]);
    const runsScorecard = steps.some(
      (step) => isObj(step) && String(step["uses"]).startsWith("ossf/scorecard-action@"),
    );
    // id-token: write is for npm trusted publishing, and for the job that
    // signs and publishes Scorecard results (scorecard.yml only).
    const scorecardJob = name === "scorecard.yml" && runsScorecard;
    if (
      isObj(jobPermissions) &&
      jobPermissions["id-token"] === "write" &&
      !inPublishEnvironment &&
      !scorecardJob
    ) {
      problems.push(`${where}: id-token: write outside the npm-publish environment`);
    }
    // The Scorecard API rejects published results from a job that breaks its
    // rules, so they are checked here before a run finds out.
    if (runsScorecard) {
      for (const key of ["env", "defaults", "container", "services"]) {
        if (job[key] !== undefined) problems.push(`${where}: Scorecard job must not set ${key}`);
      }
      for (const step of steps) {
        const uses = isObj(step) ? step["uses"] : undefined;
        if (typeof uses !== "string" || !SCORECARD_ALLOWED_ACTION.test(uses)) {
          problems.push(`${where}: Scorecard job step not on the API's allowed list`);
        }
      }
      for (const key of ["env", "defaults"]) {
        if (workflow[key] !== undefined) {
          problems.push(`${name}: a Scorecard workflow must not set top-level ${key}`);
        }
      }
    }
    if (typeof job["uses"] === "string" && !PINNED_ACTION.test(job["uses"])) {
      problems.push(`${where}: reusable workflow not pinned to a commit SHA: ${job["uses"]}`);
    }
    // The publishing job: only from a v* tag, and it never runs project code
    // (an install script would otherwise get the OIDC token).
    if (name === "release.yml" && inPublishEnvironment) {
      const condition = job["if"];
      if (
        typeof condition !== "string" ||
        !condition.includes("startsWith(github.ref, 'refs/tags/v')")
      ) {
        problems.push(`${where}: the publish job must run only on a v* tag`);
      }
    }

    let publishes = false;
    for (const [stepIndex, step] of steps.entries()) {
      const at = `${where} step ${String(stepIndex + 1)}`;
      if (!isObj(step)) continue;
      checkEnvImages(at, step["env"]);
      const uses = step["uses"];
      if (typeof uses === "string") {
        if (uses.startsWith("./")) {
          problems.push(
            `${at}: local action not allowed (its code comes from the checked-out ref)`,
          );
        } else if (!PINNED_ACTION.test(uses) && !PINNED_IMAGE.test(uses)) {
          problems.push(`${at}: not pinned to a full commit SHA: ${uses}`);
        }
        if (PUBLISH_ACTION.test(uses)) publishes = true;
        if (uses.startsWith("actions/checkout@")) {
          if (name === "release.yml" && inPublishEnvironment) {
            problems.push(`${at}: the publish job must not check out or install project code`);
          }
          const withs = step["with"];
          const persists = !isObj(withs) || withs["persist-credentials"] !== false;
          // The exemption comment must sit just above this step's own node.
          const stepLine = lineOf(["jobs", jobId, "steps", stepIndex]);
          const above = stepLine < 0 ? [] : lines.slice(Math.max(0, stepLine - 3), stepLine);
          const exempt = above.some((l) => /#\s*needs credentials:/.test(l));
          if (persists && !exempt) {
            problems.push(`${at}: checkout without persist-credentials: false`);
          }
        }
      }
      // Script-injection sinks besides run: (values go through env: instead).
      const withs = isObj(step["with"]) ? step["with"] : {};
      const sinks: [string, unknown][] = [
        ["with.script", withs["script"]],
        ["working-directory", step["working-directory"]],
        ["shell", step["shell"]],
      ];
      for (const [key, value] of sinks) {
        if (typeof value === "string" && value.includes("${{")) {
          problems.push(`${at}: a \${{ }} expression inside ${key}`);
        }
      }
      const run = step["run"];
      if (typeof run === "string") {
        // All values go through env: and are quoted. Any ${{ }} inside a
        // script is a script-injection risk (event data, branch names, inputs).
        if (run.includes("${{")) problems.push(`${at}: a \${{ }} expression inside run:`);
        if (publishesForReal(run)) publishes = true;
        if (
          name === "release.yml" &&
          inPublishEnvironment &&
          INSTALLS_CODE.test(stripComments(run))
        ) {
          problems.push(`${at}: the publish job must not check out or install project code`);
        }
      }
    }
    if (publishes && !inPublishEnvironment) {
      problems.push(`${where}: a package publish outside the npm-publish environment`);
    }
  }
  return problems;
}

/** .gitleaks.toml: any allowlisted path must be a demo or test fixture path. */
export function checkGitleaksConfig(text: string): string[] {
  const problems: string[] = [];
  if (!/^\s*useDefault\s*=\s*true\s*$/m.test(text)) problems.push("gitleaks: useDefault is off");
  if (/disabledRules/.test(text)) problems.push("gitleaks: built-in rules are disabled");
  // Allowlists by content or commit would hide real secrets anywhere.
  for (const key of ["regexes", "stopwords", "commits"]) {
    if (new RegExp(`^\\s*${key}\\s*=`, "m").test(text)) {
      problems.push(`gitleaks: allowlist by ${key} is not allowed`);
    }
  }
  for (const block of text.matchAll(/paths\s*=\s*\[([\s\S]*?)\]/g)) {
    for (const entry of (block[1] ?? "").matchAll(/'''(.*?)'''|"(.*?)"/g)) {
      const path = entry[1] ?? entry[2] ?? "";
      if (path.includes("..")) {
        problems.push(`gitleaks: allowlisted path contains ..: ${path}`);
        continue;
      }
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
