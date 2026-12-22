/**
 * The workflow artifact contract (docs/CI_Artifact_Actions.md): every upload to and download from the Actions
 * artifact store under .github/workflows, read from the workflow files and held to what this file states.
 *
 * What it holds, and why each part is here:
 *   PIN        both artifact actions are referenced by one full upstream commit, the release named beside it. A tag
 *              can be moved (upstream's releases are not immutable); a commit cannot. An artifact action of another
 *              owner, in another letter case, at another ref or as a sub-action is read as one and refused here.
 *   INVENTORY  the complete list of operations: which job and step, upload or download, its condition and every
 *              input. An artifact that is no longer uploaded, a changed name, selection, extraction directory,
 *              retention or missing-file behaviour is a difference from this list.
 *   LAYOUT     where a download puts what an earlier job uploaded, derived from the upstream action's documented
 *              rule for the inputs used here, against the paths the consuming steps read. A consumer that reads a
 *              directory no artifact is extracted to, or an artifact nothing reads, is reported.
 *   COMPARISON the canonical build's compare step: present, unconditional, and running exactly the command derived
 *              from the matrix and the extraction directories.
 *   SOURCE     each uploaded path is named by the job's own step that writes or checks it.
 *   STEPS      every step of every job the artifacts move through, in order, by a fingerprint of what the step says:
 *              its action, inputs, condition, environment and the text of its script (one thing is left out on
 *              purpose: which major release tag, at or above a stated one, one of GitHub's own actions is named by).
 *              An added, removed, moved or changed step is a difference, whatever it does: this is what holds that
 *              nothing else touches the files between the step that makes them and the step that uploads, downloads
 *              or compares them.
 *   JOBS       those jobs, the jobs that decide whether they run and the gate that reports them: everything each says
 *              outside its steps, by fingerprint, with the check-run name, dependencies, condition, runner, matrix,
 *              time limit, token, environment and outputs also read out for a report that says what changed. And the
 *              ids of all the jobs of each of the three workflows.
 *   AUTHORITY  everything a workflow that moves artifacts says outside its jobs (name, triggers with their filters,
 *              token, concurrency), by fingerprint; the token of every job; the actions the workflow may use, in any
 *              job, and how each is referenced; no download from another run or repository; the known forms of
 *              reaching the artifact store outside the two actions; no reusable workflow or local action, whose
 *              artifact operations this file could not list.
 *
 * Not held: the steps and the shape of the Generation-2 workflow's jobs that move no artifacts (its prototype tests,
 * closure suites and CodeQL job; their ids, tokens and actions are held), and every workflow that moves none. The
 * canonical build's decision job and gate are also held, by their own assertions, in
 * test/Sp1ImplCanonicalBuildWorkflow.test.ts.
 *
 * After an intended change to one of these workflows, `describeWorkflows(readWorkflowFiles())` prints what the files
 * now say in the shape of the constants below; the difference is the review.
 *
 * A static read: a YAML parse for the structure, the text for what YAML does not keep (the release comment beside a
 * pinned commit). It shows what the files say, not what a runner did with them; the hosted runs show that.
 *
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { load } from "js-yaml";

/** An upstream action held to one commit of its official repository, and the release that commit is. */
export interface ActionPin {
  action: string;
  commit: string;
  release: string;
}

/**
 * The two pins. Each commit is what `git ls-remote https://github.com/<action>` reports for the release tag, and was
 * the tip of that repository's main branch when it was read (2026-12-22 UTC). To move one: read the new tag the same
 * way, change the commit and the release here, the `uses:` lines with their comments, and the document's table.
 */
export const UPLOAD_ARTIFACT: ActionPin = {
  action: "actions/upload-artifact",
  commit: "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
  release: "v7.0.2",
};
export const DOWNLOAD_ARTIFACT: ActionPin = {
  action: "actions/download-artifact",
  commit: "9000827ccba6bdab643e8b6fd33ac0654aef8333",
  release: "v8.0.2",
};
/** The reference a workflow writes after `uses:`. */
export const pinned = (pin: ActionPin): string => `${pin.action}@${pin.commit}`;

/**
 * How each action the three workflows use may be referenced, in any of their jobs: at exactly one commit, or by a
 * major release tag (`@v7`) no older than the one stated. The second form is how the repository names GitHub's own
 * actions other than the two above; moving one to a later major is a change of its own, an earlier major is refused.
 */
export const ACTION_REFERENCES: Record<string, { commit: string } | { majorAtLeast: number }> = {
  "actions/upload-artifact": { commit: UPLOAD_ARTIFACT.commit },
  "actions/download-artifact": { commit: DOWNLOAD_ARTIFACT.commit },
  "crytic/slither-action": { commit: "b52cc1cbfee9ca3e8722dd5224299d16c9a6b80f" },
  "actions/checkout": { majorAtLeast: 7 },
  "actions/setup-node": { majorAtLeast: 7 },
  "github/codeql-action/init": { majorAtLeast: 4 },
  "github/codeql-action/analyze": { majorAtLeast: 4 },
  "github/codeql-action/upload-sarif": { majorAtLeast: 4 },
};

export type WorkflowFiles = Record<string, string>;

export interface ArtifactOperation {
  workflow: string;
  job: string;
  step: string;
  kind: "upload" | "download";
  /** The step's `if:`, or null when it has none. */
  condition: string | null;
  /** The step's `with:`, every value as text; a multi-line value as its non-empty lines joined by a newline. */
  inputs: Record<string, string>;
}

/** A `permissions:` block: scope to level; `{ "(every scope)": "write-all" }` for the one-word form; null for none. */
export type Token = Record<string, string> | null;

export interface JobShape {
  /** The check-run name GitHub reports (before any matrix expression is rendered). */
  name: string;
  needs: string[];
  condition: string | null;
  runsOn: string;
  matrix: Record<string, string>[];
  /** `strategy.fail-fast`, or null when the job has no strategy or leaves it to the default. */
  failFast: boolean | null;
  timeoutMinutes: number | null;
  permissions: Token;
  env: Record<string, string> | null;
  outputs: Record<string, string> | null;
  /**
   * Fingerprint of everything the job says outside its steps, as parsed. The fields above are read from the same
   * keys for a report a reader can follow; this is what holds a key or a form of value they do not read.
   */
  body: string;
  /** Every step in order, each as `<fingerprint> <name>`: the fingerprint of what it says (see `stepSaid`). */
  steps: string[];
}

export interface WorkflowShape {
  /** The events that start the workflow, in the file's order. */
  triggers: string[];
  /** The token the workflow grants every job that does not state its own. */
  permissions: Token;
  /** Fingerprint of everything the file says outside `jobs:`, as parsed. */
  head: string;
  /** The ids of all its jobs, in the file's order. */
  jobIds: string[];
  /** Every action a step of the workflow may use, by name, whatever the job (how: ACTION_REFERENCES). */
  actions: string[];
  /** The jobs outside ARTIFACT_JOBS that hold a token of their own. Every other such job states none. */
  otherTokens: Record<string, Record<string, string>>;
}

const RUNNER_TEMP = "${{ runner.temp }}";
const REBUILD = "needs.changes.outputs.rebuild == 'true'";
const VNEXT_SCOPE =
  "${{ !cancelled() && (github.event_name != 'pull_request' || needs.pull-request-scope.outputs.changed == 'true') }}";

/** Every artifact operation under .github/workflows, in file and step order. */
export const ARTIFACT_OPERATIONS: ArtifactOperation[] = [
  {
    workflow: "rustsec-audit.yml",
    job: "drift",
    step: "Keep the live observation",
    kind: "upload",
    condition: "${{ !cancelled() }}",
    inputs: {
      name: "rustsec-live-observation",
      path: `${RUNNER_TEMP}/rustsec-live.json`,
      "if-no-files-found": "ignore",
      "retention-days": "30",
    },
  },
  {
    workflow: "sp1-canonical-build.yml",
    job: "build",
    step: "Upload the build's record and ELFs",
    kind: "upload",
    condition: `always() && ${REBUILD}`,
    inputs: {
      name: "canonical-build-${{ matrix.runner }}",
      path: `${RUNNER_TEMP}/canonical`,
      "retention-days": "90",
      "if-no-files-found": "error",
    },
  },
  {
    workflow: "sp1-canonical-build.yml",
    job: "vkey-recompute",
    step: "Download the builds",
    kind: "download",
    condition: null,
    inputs: { pattern: "canonical-build-*", path: "builds", "digest-mismatch": "error" },
  },
  {
    workflow: "sp1-canonical-build.yml",
    job: "vkey-recompute",
    step: "Upload the recompute records",
    kind: "upload",
    condition: "always()",
    inputs: { name: "vkey-recompute", path: "recompute", "retention-days": "90", "if-no-files-found": "error" },
  },
  {
    workflow: "sp1-canonical-build.yml",
    job: "compare",
    step: "Download the builds and recomputes",
    kind: "download",
    condition: null,
    inputs: { path: "artifacts", "digest-mismatch": "error" },
  },
  {
    workflow: "sp1-canonical-build.yml",
    job: "compare",
    step: "Upload the observation and its raw records (the committed evidence's layout)",
    kind: "upload",
    condition: "always()",
    inputs: {
      name: "canonical-rebuild-evidence",
      path: `${RUNNER_TEMP}/canonical-rebuild-github.raw.json\n${RUNNER_TEMP}/canonical-rebuild-github`,
      "retention-days": "90",
      "if-no-files-found": "error",
    },
  },
  {
    workflow: "vnext-kernel-assurance.yml",
    job: "slither",
    step: "Upload raw Slither JSON (diagnostic)",
    kind: "upload",
    condition: "${{ always() && hashFiles('prototype/vnext-kernel/slither-raw.json') != '' }}",
    inputs: {
      name: "vnext-kernel-slither-raw",
      path: "prototype/vnext-kernel/slither-raw.json",
      "if-no-files-found": "warn",
    },
  },
  {
    workflow: "vnext-kernel-assurance.yml",
    job: "slither",
    step: "Upload raw Slither SARIF (complete, diagnostic)",
    kind: "upload",
    condition: "${{ always() && hashFiles('slither-vnext-kernel-results.sarif') != '' }}",
    inputs: {
      name: "vnext-kernel-slither-sarif-raw",
      path: "slither-vnext-kernel-results.sarif",
      "if-no-files-found": "warn",
    },
  },
  {
    workflow: "vnext-kernel-assurance.yml",
    job: "slither",
    step: "Upload SARIF projection report (diagnostic)",
    kind: "upload",
    condition: "${{ always() && hashFiles('slither-vnext-kernel-projection-report.json') != '' }}",
    inputs: {
      name: "vnext-kernel-slither-sarif-projection",
      path: "slither-vnext-kernel-projection-report.json\nslither-vnext-kernel-results.github.sarif",
      "if-no-files-found": "warn",
    },
  },
  {
    workflow: "vnext-kernel-assurance.yml",
    job: "authority-completeness",
    step: "Upload authority census",
    kind: "upload",
    condition: "always()",
    inputs: {
      name: "vnext-kernel-authority-census",
      path: "prototype/vnext-kernel/AUTHORITY_CENSUS.json",
      "if-no-files-found": "ignore",
    },
  },
  {
    workflow: "vnext-kernel-assurance.yml",
    job: "stateful-authority",
    step: "Upload the stateful evidence receipt",
    kind: "upload",
    condition: "always()",
    inputs: {
      name: "vnext-kernel-stateful-authority-evidence",
      path: "prototype/vnext-kernel/STATEFUL_AUTHORITY_EVIDENCE.json",
      "if-no-files-found": "ignore",
    },
  },
];

/** What each workflow that moves artifacts says outside its jobs, and what its jobs may hold and use. */
export const ARTIFACT_WORKFLOWS: Record<string, WorkflowShape> = {
  "rustsec-audit.yml": {
    triggers: ["schedule", "workflow_dispatch", "pull_request", "push"],
    permissions: { contents: "read" },
    head: "73904e1af9294eb3d676554e47e4ce1c",
    jobIds: ["drift"],
    actions: ["actions/checkout", "actions/setup-node", "actions/upload-artifact"],
    otherTokens: {},
  },
  "sp1-canonical-build.yml": {
    triggers: ["pull_request", "push", "workflow_dispatch"],
    permissions: { contents: "read" },
    head: "30f2c48cc221cdc1bbc3ffa0507e8933",
    jobIds: ["changes", "build", "vkey-recompute", "compare", "gate"],
    actions: ["actions/checkout", "actions/setup-node", "actions/upload-artifact", "actions/download-artifact"],
    otherTokens: {},
  },
  "vnext-kernel-assurance.yml": {
    triggers: ["push", "pull_request", "workflow_dispatch"],
    permissions: { contents: "read" },
    head: "4816e609c78916b0e64416d768127299",
    jobIds: [
      "pull-request-scope",
      "prototype-tests",
      "experimental-pq-closures",
      "slither",
      "authority-completeness",
      "stateful-authority",
      "codeql",
    ],
    actions: [
      "actions/checkout",
      "actions/setup-node",
      "crytic/slither-action",
      "actions/upload-artifact",
      "github/codeql-action/upload-sarif",
      "github/codeql-action/init",
      "github/codeql-action/analyze",
    ],
    otherTokens: { codeql: { contents: "read", "security-events": "write" } },
  },
};

/**
 * The jobs the artifacts move through, the jobs that decide whether those run, and the gate that reports the
 * canonical build: one entry per job id.
 */
export const ARTIFACT_JOBS: Record<string, Record<string, JobShape>> = {
  "rustsec-audit.yml": {
    drift: {
      name: "RustSec advisory drift (reporting; not a required check)",
      needs: [],
      condition: null,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 45,
      permissions: null,
      env: { CARGO_AUDIT_VERSION: "0.22.2", CARGO_NET_RETRY: "6" },
      outputs: null,
      body: "7005bcd459dce2f00302d99eec4a5c35",
      steps: [
        "1c742aa16e7f614dd3b2b8f7d9702bcd Checkout repository",
        "e1db7d4e75e0438eb3d401006d9744d8 Set up Node.js",
        "737efbf89fef5cdb8b48bed88ea1ff6e Install dependencies",
        "bec60f4fb7c7023afc87cdf67e348eb1 Install stable Rust and the pinned cargo-audit",
        "856e87e1647a135e401ab5e3a416bf05 Fetch the RustSec advisory database (infrastructure; a failure here is not a finding)",
        "d45e2f89718213a7148ff6dcdd76cb89 Fetch the locked crates (infrastructure; a failure here is not a finding)",
        "542c3fb2e4226aabc41ce60ce72fae4a Measure (cargo audit --no-yanked, crates.io yanked status, cargo tree, pinned crate sources)",
        "5e53ebd3b5c2f94f81a8c6b9c67bc8bb Reconcile with the committed record (exit 1 drift, 2 cleanup, 3 unavailable, 4 fix measurement incomplete)",
        "1dc2eedaab68851263fe8d5df0dd3a12 Keep the live observation",
      ],
    },
  },
  "sp1-canonical-build.yml": {
    changes: {
      name: "SP1 canonical build inputs",
      needs: [],
      condition: null,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 10,
      permissions: null,
      env: null,
      outputs: { rebuild: "${{ steps.decide.outputs.rebuild }}" },
      body: "b1a1638ea4153bf588747a0dac1efb5d",
      steps: [
        "d8066e790a7f9fcbf13e762c00267834 Checkout repository (full history, for the diff)",
        "6a1ff8c77f4a3a57d0781db3990197de Decide whether an input of the canonical build changed",
      ],
    },
    build: {
      name: "Canonical build (${{ matrix.runner }})",
      needs: ["changes"],
      condition: null,
      runsOn: `\${{ ${REBUILD} && matrix.runner || 'ubuntu-latest' }}`,
      matrix: [{ runner: "ubuntu-24.04" }, { runner: "ubuntu-22.04" }],
      failFast: false,
      timeoutMinutes: 90,
      permissions: null,
      env: null,
      outputs: null,
      body: "5be1cfd19f0b60cd9ab3f5d0ced2e101",
      steps: [
        "92a478b02ac64e1eee338cb5ae1a51f5 Checkout repository",
        "b30fbad5e247c60b31fc96a8b12a46e7 Set up Node.js (reads the designation)",
        "a73c870f3b68a7e6d4cb0420d8bf6a57 Free runner disk for the 7 GB vendor image",
        "fac8738410544358d340548ea11ac31e Canonical build of the designated subject (vendor image by digest)",
        "75b3c3d3341aa73b2a44d429e29af8a7 Upload the build's record and ELFs",
      ],
    },
    "vkey-recompute": {
      name: "Recompute the vkey outside the build",
      needs: ["changes", "build"],
      condition: REBUILD,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 45,
      permissions: null,
      env: null,
      outputs: null,
      body: "c3548c3773c1ddae206007bfb0264c01",
      steps: [
        "3510282a2222a428c3a9330525cdc2a2 Download the builds",
        "f0c6e20524d2c38f6a4cf2a88b5a3cd2 Released cargo-prove v6.3.1, verified against its published digest",
        "0df8c68cf55be35468f6c3eca8006a79 Recompute each ELF's vkey (the ELF files only; no source, no build environment)",
        "e1b2a2c3d4d1c71b6e90d190b7ef3714 Upload the recompute records",
      ],
    },
    compare: {
      name: "Compare with the designation",
      needs: ["changes", "build", "vkey-recompute"],
      condition: REBUILD,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 20,
      permissions: null,
      env: null,
      outputs: null,
      body: "bfab921ea6e92c96d13b0a9eeebcb377",
      steps: [
        "bf6e217eb0c4383857f71a600ba97dc5 Checkout repository (full history)",
        "e1db7d4e75e0438eb3d401006d9744d8 Set up Node.js",
        "737efbf89fef5cdb8b48bed88ea1ff6e Install dependencies",
        "2389b9e78c10f505e746ca5e657739a3 Download the builds and recomputes",
        "9e91fa0817025391c50b1e8dfb5d5e43 Compare every host and the recompute with the designation (two hosts required)",
        "2726f7258fba54cf734d60a72c01e52e Upload the observation and its raw records (the committed evidence's layout)",
      ],
    },
    gate: {
      name: "SP1 canonical build gate",
      needs: ["changes", "build", "vkey-recompute", "compare"],
      condition: "always()",
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 5,
      permissions: null,
      env: null,
      outputs: null,
      body: "6850a4664947deec7b17dffbb5a79523",
      steps: [
        "dffa9dd5ea44017545efbdd4eea641f6 Checkout the decision script",
        "dbf7fe11434e8693677a79f4fa928364 Every job the change requires passed",
      ],
    },
  },
  "vnext-kernel-assurance.yml": {
    "pull-request-scope": {
      name: "Check prototype paths",
      needs: [],
      condition: "${{ github.event_name == 'pull_request' }}",
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 5,
      permissions: null,
      env: null,
      outputs: { changed: "${{ steps.paths.outputs.changed }}" },
      body: "5d398b06031b662ed47d02ec27f22139",
      steps: [
        "ee1f798968301c3b6987b5144c4fb281 (step 1)",
        "d318aed82a1f7615c1da3a24b1946ab8 Match the push path scope against the PR diff",
      ],
    },
    slither: {
      name: "Slither",
      needs: ["pull-request-scope"],
      condition: VNEXT_SCOPE,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 30,
      permissions: { contents: "read", "security-events": "write" },
      env: null,
      outputs: null,
      body: "b41ccb80a8e0a5e746fc168267917c82",
      steps: [
        "c1dd6367b3b46ed134fdc3f3eaa206cd Checkout repository",
        "e1db7d4e75e0438eb3d401006d9744d8 Set up Node.js",
        "737efbf89fef5cdb8b48bed88ea1ff6e Install dependencies",
        "fcba6e8d9198d57122ff682f9fd6889d Run Slither",
        "4b9e61028a1b9201127d2644fb317733 Upload raw Slither JSON (diagnostic)",
        "470cfcc0ddd43128dc3ef5ca57dcb25a Upload raw Slither SARIF (complete, diagnostic)",
        "9ff49424d63aa7ddda1e57061e7762a2 Project SARIF to distinct project-owned findings",
        "015041724e52acca2565f87bb52649bb Upload SARIF projection report (diagnostic)",
        "f0e265bac6d5a934d5acdbe386eb19e6 Upload projected SARIF to GitHub Code Scanning",
        "ba927e53a6f2a61fb210a1b3b949000e Validate scanner triage completeness",
        "a5ed7ef345b61f2a7c25c9826da411e0 Compile prototype (isolated Hardhat config; contracts/ untouched)",
        "1d1d354cbd029b0a4a7f3020ac8a7f3a Verify scanner receipt byte identity",
        "10e0ec77eecd720b55f3b58617b5de0b Verify publication container",
      ],
    },
    "authority-completeness": {
      name: "Authority Completeness",
      needs: ["pull-request-scope"],
      condition: VNEXT_SCOPE,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 20,
      permissions: null,
      env: null,
      outputs: null,
      body: "aceb916c5860adc82f2c82f05c025fdf",
      steps: [
        "1c742aa16e7f614dd3b2b8f7d9702bcd Checkout repository",
        "e1db7d4e75e0438eb3d401006d9744d8 Set up Node.js",
        "737efbf89fef5cdb8b48bed88ea1ff6e Install dependencies",
        "03a0fac2acad64cab1f43f5397ee8ab0 Compile prototype (isolated Hardhat config; contracts/ untouched)",
        "d1c865030601941f4c5cdd21adc1583a Run authority-path completeness checker",
        "28a8b0334c9f286845da4acea6ea798f Prove the checker detects the historical and adversarial bypass classes",
        "e462508693b4ffea2275cabd0df19d40 Upload authority census",
      ],
    },
    "stateful-authority": {
      name: "Stateful Authority",
      needs: ["pull-request-scope"],
      condition: VNEXT_SCOPE,
      runsOn: "ubuntu-latest",
      matrix: [],
      failFast: null,
      timeoutMinutes: 30,
      permissions: null,
      env: null,
      outputs: null,
      body: "de3d95677dac99b7012111340b736502",
      steps: [
        "c1dd6367b3b46ed134fdc3f3eaa206cd Checkout repository",
        "e1db7d4e75e0438eb3d401006d9744d8 Set up Node.js",
        "737efbf89fef5cdb8b48bed88ea1ff6e Install dependencies",
        "03a0fac2acad64cab1f43f5397ee8ab0 Compile prototype (isolated Hardhat config; contracts/ untouched)",
        "3d2afd747fee36083247244c6e0b0622 Run the stateful adversarial authority campaign",
        "b81259bc6692becbb19135cb6a19480e Reproduce the sustained composition defects",
        "bb1d7db9e4f3d55744eeba4f27606e5d Prove the stateful properties detect deliberately weakened kernels",
        "95a1240ebd8f8956a2463b7eaae6ec91 Regenerate the stateful evidence receipt",
        "f48f2dcbad080b6b07b9203d9b6ea295 Assert the regenerated receipt is byte-identical to the committed one",
        "e9ff4c03d0d9a1c722f640d41e65682d Upload the stateful evidence receipt",
      ],
    },
  },
};

/**
 * Every line of the recompute job that names a downloaded build: the directory, the ELF path, the presence check,
 * the hash and the vkey computation. They read the downloaded files as data.
 */
export const RECOMPUTE_READS = [
  'build="builds/canonical-build-$runner"',
  'elf="$build/elf/$p"',
  'test -s "$elf" || { echo "$elf is missing: the build on $runner did not produce it" >&2; exit 1; }',
  'elf_sha256="$(sha256sum "$elf" | cut -d\' \' -f1)"',
  'vkey_output="$("$CARGO_PROVE" prove vkey --elf "$elf" 2>&1 | tail -3 | tr \'\\n\' \' \')"',
];

/**
 * Every line of the recompute job that names the uploaded records: the directory, one record per runner, and what
 * is written to it. The comparison reads each ELF's hash and vkey output from these records.
 */
export const RECOMPUTE_WRITES = [
  "mkdir -p recompute",
  'record="recompute/canonical-build-$runner.txt"',
  '} > "$record"',
  'echo "elf_${p}_sha256=$elf_sha256" >> "$record"',
  'echo "vkey_output_${p}=$vkey_output" >> "$record"',
  'cat "$record"',
];

// ---------------------------------------------------------------------------------------------------------------
// Reading the workflows

type Mapping = Record<string, unknown>;
const isMapping = (v: unknown): v is Mapping => typeof v === "object" && v !== null && !Array.isArray(v);
const asText = (v: unknown): string | null => (v === undefined || v === null ? null : String(v));
const asLines = (v: unknown): string =>
  String(v)
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .join("\n");
const textMap = (v: unknown): Record<string, string> | null =>
  isMapping(v) ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, asLines(x)])) : null;
/** `permissions:` as a token. The one-word forms (`write-all`, `read-all`) cover every scope and are kept as such. */
const tokenOf = (v: unknown): Token =>
  v === undefined || v === null ? null : (textMap(v) ?? { "(every scope)": String(v) });

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
/**
 * A parsed value in the one form its spelling is made from: every mapping's keys in order, and every value JSON has
 * no spelling for written out, so that none of them passes as null or as an empty mapping.
 */
function spelled(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(spelled);
  if (v instanceof Date) return `(date ${v.toISOString()})`;
  if (isMapping(v)) {
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, spelled(v[k])]),
    );
  }
  if (typeof v === "number" && !Number.isFinite(v)) return `(number ${String(v)})`;
  if (typeof v === "bigint") return `(integer ${String(v)})`;
  if (v === undefined) return "(undefined)";
  return v;
}
/** One spelling of a parsed value: the JSON of its `spelled` form. */
const canonical = (v: unknown): string => JSON.stringify(spelled(v));
/** The length of a fingerprint: the first 32 hexadecimal characters (128 bits) of a SHA-256. */
const FINGERPRINT = 32;
/** The fingerprint of a parsed value: of its one spelling. */
const fingerprint = (v: unknown): string => sha256(canonical(v)).slice(0, FINGERPRINT);

/**
 * Whether `uses` names an upload-artifact or download-artifact action: of any owner, in any letter case (GitHub
 * resolves an action's owner and repository without regard to case), at any ref, a sub-action (`.../merge@`)
 * included. So a fork, a tag, a case variant or a sub-action in the evidence path is read as an artifact operation,
 * and then refused by the pin. Null for every other action.
 */
function artifactReference(uses: string): { kind: "upload" | "download" } | null {
  const m = /^[^/@\s]+\/(upload|download)-artifact(?:\/[^@\s]*)?@\S+$/i.exec(uses);
  return m ? { kind: m[1].toLowerCase() as "upload" | "download" } : null;
}

/** An action reference without its ref: `owner/repo[/path]`. */
const actionName = (uses: string): string => (uses.includes("@") ? uses.slice(0, uses.lastIndexOf("@")) : uses);

/** Why `uses` is not how its action may be referenced (ACTION_REFERENCES); null when it is. */
function referenceProblem(uses: string): string | null {
  const name = actionName(uses);
  const ref = uses.slice(name.length + 1);
  const rule = ACTION_REFERENCES[name];
  if (rule === undefined) return "an action this contract does not list";
  if ("commit" in rule) return ref === rule.commit ? null : `${name} is held to the commit ${rule.commit}`;
  // A major release tag as it is written: `v` and the number, with no leading zero and no other form.
  const major = /^v([1-9]\d{0,3})$/.exec(ref);
  return major !== null && Number(major[1]) >= rule.majorAtLeast
    ? null
    : `${name} is named by a major release tag, v${rule.majorAtLeast} or later`;
}

/**
 * What a step says, for its fingerprint: every key it sets, with two replacements. Its script is replaced by the
 * script's SHA-256. And where the action may be named by a major release tag (ACTION_REFERENCES) and is named by one
 * no older than the stated major, the tag is replaced by words: moving `actions/checkout` to a later major tag
 * changes no fingerprint, because that is another change's subject. An older tag, an exact release, a commit, a
 * branch or another action is part of what the step says.
 */
function stepSaid(step: Mapping): Mapping {
  const said: Mapping = { ...step };
  const uses = asText(step.uses);
  if (uses !== null) {
    const rule = ACTION_REFERENCES[actionName(uses)];
    if (rule !== undefined && "majorAtLeast" in rule && referenceProblem(uses) === null) {
      said.uses = `${actionName(uses)}@(major release tag, v${rule.majorAtLeast} or later)`;
    }
  }
  if (typeof step.run === "string") said.run = `sha256:${sha256(step.run)}`;
  return said;
}

interface Step {
  name: string;
  uses: string | null;
  run: string | null;
  condition: string | null;
  inputs: Record<string, string>;
  fingerprint: string;
  /** The one spelling the fingerprint is of, for a report a reader can compare. */
  said: string;
}
interface Job {
  id: string;
  shape: JobShape;
  steps: Step[];
  /** The keys the job sets outside `steps:`, for a report a reader can compare. */
  keys: string[];
  /** Whether the matrix is a plain `include:` list of flat cells, the one form the layout is derived from. */
  matrixRead: boolean;
  /** The reusable workflow the job calls instead of running steps, or null. */
  calls: string | null;
}
interface Workflow {
  file: string;
  triggers: string[];
  permissions: Token;
  head: string;
  /** The keys the file sets outside `jobs:`. */
  headKeys: string[];
  jobs: Job[];
}

/** The workflow files of the repository, by file name, with LF line ends. */
export function readWorkflowFiles(dir = ".github/workflows"): WorkflowFiles {
  const files: WorkflowFiles = {};
  for (const file of readdirSync(resolve(dir))
    .filter((f) => /\.ya?ml$/.test(f))
    .sort()) {
    files[file] = readFileSync(resolve(dir, file), "utf8").replace(/\r\n/g, "\n");
  }
  return files;
}

function parseWorkflow(file: string, source: string): Workflow {
  const doc = load(source);
  if (!isMapping(doc)) throw new Error(`${file}: not a YAML mapping`);
  // Everything outside `jobs:`, key for key as parsed: no key is renamed, folded onto another or dropped, and each is
  // an own property of the copy whatever its name.
  const head: Mapping = Object.fromEntries(Object.entries(doc).filter(([key]) => key !== "jobs"));
  const on = head.on;
  const triggers =
    typeof on === "string" ? [on] : Array.isArray(on) ? on.map(String) : isMapping(on) ? Object.keys(on) : [];
  const jobs: Job[] = [];
  for (const [id, raw] of Object.entries(isMapping(doc.jobs) ? doc.jobs : {})) {
    if (!isMapping(raw)) throw new Error(`${file}: job ${id} is not a mapping`);
    const strategy = isMapping(raw.strategy) ? raw.strategy : {};
    const matrix = isMapping(strategy.matrix) ? strategy.matrix : null;
    const include = matrix !== null && Array.isArray(matrix.include) ? matrix.include : [];
    const matrixRead =
      strategy.matrix === undefined ||
      (matrix !== null && Object.keys(matrix).every((k) => k === "include") && include.every(isMapping));
    const needs = raw.needs === undefined ? [] : Array.isArray(raw.needs) ? raw.needs.map(String) : [String(raw.needs)];
    const steps = (Array.isArray(raw.steps) ? raw.steps : []).map((s, i): Step => {
      if (!isMapping(s)) throw new Error(`${file}: job ${id} step ${i + 1} is not a mapping`);
      const said = stepSaid(s);
      return {
        name: asText(s.name) ?? `(step ${i + 1})`,
        uses: asText(s.uses),
        run: asText(s.run),
        condition: asText(s.if)?.trim() ?? null,
        inputs: textMap(s.with) ?? {},
        fingerprint: fingerprint(said),
        said: canonical(said),
      };
    });
    jobs.push({
      id,
      shape: {
        name: asText(raw.name) ?? id,
        needs,
        condition: asText(raw.if)?.trim() ?? null,
        runsOn: asLines(raw["runs-on"] ?? ""),
        matrix: include.map((cell) => textMap(cell) ?? {}),
        failFast: typeof strategy["fail-fast"] === "boolean" ? strategy["fail-fast"] : null,
        timeoutMinutes: typeof raw["timeout-minutes"] === "number" ? raw["timeout-minutes"] : null,
        permissions: tokenOf(raw.permissions),
        env: textMap(raw.env),
        outputs: textMap(raw.outputs),
        body: fingerprint(Object.fromEntries(Object.entries(raw).filter(([key]) => key !== "steps"))),
        steps: steps.map((s) => `${s.fingerprint} ${s.name}`),
      },
      steps,
      keys: Object.keys(raw).filter((key) => key !== "steps"),
      matrixRead,
      calls: asText(raw.uses),
    });
  }
  return {
    file,
    triggers,
    permissions: tokenOf(head.permissions),
    head: fingerprint(head),
    headKeys: Object.keys(head),
    jobs,
  };
}

/**
 * What the workflow files say now, in the shape of ARTIFACT_WORKFLOWS and ARTIFACT_JOBS: for restating the constants
 * after an intended change, and for reading what changed.
 */
export function describeWorkflows(
  files: WorkflowFiles,
): Record<string, WorkflowShape & { jobs: Record<string, JobShape> }> {
  const out: Record<string, WorkflowShape & { jobs: Record<string, JobShape> }> = {};
  for (const [file, source] of Object.entries(files)) {
    const workflow = parseWorkflow(file, source);
    const listed = Object.keys(ARTIFACT_JOBS[file] ?? {});
    out[file] = {
      triggers: workflow.triggers,
      permissions: workflow.permissions,
      head: workflow.head,
      jobIds: workflow.jobs.map((j) => j.id),
      actions: [
        ...new Set(workflow.jobs.flatMap((j) => j.steps.flatMap((s) => (s.uses === null ? [] : [actionName(s.uses)])))),
      ],
      otherTokens: Object.fromEntries(
        workflow.jobs
          .filter((j) => !listed.includes(j.id) && j.shape.permissions !== null)
          .map((j) => [j.id, j.shape.permissions as Record<string, string>]),
      ),
      jobs: Object.fromEntries(workflow.jobs.map((j) => [j.id, j.shape])),
    };
  }
  return out;
}

interface Located extends ArtifactOperation {
  uses: string;
  /** The text of the comment beside the reference: the release the commit is. */
  release: string | null;
}

/** The artifact operations a set of workflows performs, and what could not be read. */
export function artifactOperations(files: WorkflowFiles): { operations: Located[]; unread: string[] } {
  const operations: Located[] = [];
  const unread: string[] = [];
  for (const [file, source] of Object.entries(files)) {
    let workflow: Workflow;
    try {
      workflow = parseWorkflow(file, source);
    } catch (error) {
      unread.push(`${file}: ${error instanceof Error ? error.message : String(error)}`);
      continue;
    }
    // The comment beside each reference, from the text; a YAML parse drops it.
    const written = source
      .split("\n")
      .map((line) => /^\s*(?:-\s+)?uses:\s*(\S+)[ \t]*(?:#[ \t]*(.*?))?[ \t]*$/.exec(line))
      .filter((m): m is RegExpExecArray => m !== null && artifactReference(m[1]) !== null)
      .map((m) => ({ uses: m[1], release: m[2] === undefined || m[2] === "" ? null : m[2] }));
    const found: Located[] = [];
    for (const job of workflow.jobs) {
      for (const step of job.steps) {
        const reference = step.uses === null ? null : artifactReference(step.uses);
        if (step.uses === null || reference === null) continue;
        found.push({
          workflow: file,
          job: job.id,
          step: step.name,
          kind: reference.kind,
          condition: step.condition,
          inputs: step.inputs,
          uses: step.uses,
          release: null,
        });
      }
    }
    // A reference the two reads do not both see as written (a quoted one, say) is not read at all, and is said so.
    if (found.length !== written.length || found.some((op, i) => op.uses !== written[i].uses)) {
      unread.push(`${file}: the parsed steps and the text disagree about the artifact actions used`);
      continue;
    }
    found.forEach((op, i) => (op.release = written[i].release));
    operations.push(...found);
  }
  return { operations, unread };
}

// ---------------------------------------------------------------------------------------------------------------
// Where a download puts what was uploaded

/**
 * Whether `text` matches a pattern whose only special characters are `*` (any run of characters, none included) and
 * `?` (any one character). Matched character by character: no pattern is turned into a regular expression. Only
 * the pattern is read for wildcards: in `text` every character is itself, a `*` or a `?` included.
 */
function wildcardMatch(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let resume = 0;
  while (t < text.length) {
    // The pattern's `*` is never a literal: without that test it would match a `*` in the text as that one
    // character, not as the start of a run.
    if (p < pattern.length && pattern[p] !== "*" && (pattern[p] === "?" || pattern[p] === text[t])) {
      p += 1;
      t += 1;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p;
      p += 1;
      resume = t;
    } else if (star !== -1) {
      // The last `*` takes one more character, and matching resumes after it.
      p = star + 1;
      resume += 1;
      t = resume;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p += 1;
  return p === pattern.length;
}

/**
 * The names an upload step gives its artifacts: one per matrix cell when the name reads the matrix as
 * `${{ matrix.<key> }}`. Any other expression in a name is left as written.
 */
function uploadedNames(operation: ArtifactOperation, job: Job): string[] {
  const template = operation.inputs.name ?? "artifact";
  if (!/\$\{\{\s*matrix\./.test(template)) return [template];
  return job.shape.matrix.map((cell) =>
    template.replace(/\$\{\{\s*matrix\.([\w-]+)\s*\}\}/g, (_m, key: string) => cell[key]),
  );
}

export interface Extraction {
  /** The directory each selected artifact is extracted to, by artifact name. */
  directories: Record<string, string>;
  /**
   * Artifacts the selection would also take if they existed when the download ran: uploaded by a job that is
   * neither before nor after the download's job, so whether they exist then is a race.
   */
  unordered: string[];
}

/**
 * Where a download extracts the artifacts it selects.
 *
 * The upstream action's documented rule (its README: "Download All Artifacts", and the `name`, `pattern` and
 * `merge-multiple` inputs), for the inputs it is read for here: with a `name`, that one artifact is extracted into
 * `path` itself; otherwise every selected artifact gets a directory named after it under `path`, unless
 * `merge-multiple` is true.
 *
 * It throws, and derives no layout, for `artifact-ids`, for a `merge-multiple` other than `true` and `false`, for a
 * `name` or `pattern` that is empty or has a character outside `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`, `*` and `?` (so
 * for braces, brackets and a negation), and for a pattern set against an artifact name that starts with a dot. It
 * does not look at the download's other inputs, nor at any input of an upload but its `name`: the inventory states
 * every input of every artifact step, and a changed one is reported there.
 *
 * One assumption beyond the README, which says only that the artifacts of the run are downloaded: the artifacts
 * that exist when a download runs are those of the jobs its own job needs, and of the jobs those need. An upload in
 * a job with no such order is returned as `unordered`, never silently counted in or out. An upload in the
 * download's own job is not counted: in the workflows read here each comes after its download, and one added or
 * moved before it is reported by the step list, not by this function.
 */
export function extraction(
  files: WorkflowFiles,
  download: ArtifactOperation,
  operations: ArtifactOperation[],
): Extraction {
  const { name, pattern, path = ".", "merge-multiple": merge, "artifact-ids": ids } = download.inputs;
  if (ids !== undefined) throw new Error("a download by artifact-ids is not read by this model");
  if (merge !== undefined && merge !== "true" && merge !== "false") {
    throw new Error(`merge-multiple: ${merge} is not read by this model`);
  }
  for (const selector of [name, pattern]) {
    if (selector !== undefined && !/^[A-Za-z0-9._*?-]+$/.test(selector)) {
      throw new Error(`the selector ${selector} is not read by this model`);
    }
  }
  const workflow = parseWorkflow(download.workflow, files[download.workflow]);
  const byId = new Map(workflow.jobs.map((job) => [job.id, job]));
  const closure = (from: string, next: (id: string) => string[]): Set<string> => {
    const seen = new Set<string>();
    const visit = (id: string) => {
      for (const other of next(id)) {
        if (!seen.has(other)) {
          seen.add(other);
          visit(other);
        }
      }
    };
    visit(from);
    return seen;
  };
  const before = closure(download.job, (id) => byId.get(id)?.shape.needs ?? []);
  const after = closure(download.job, (id) => workflow.jobs.filter((j) => j.shape.needs.includes(id)).map((j) => j.id));
  const selects = (artifact: string): boolean => {
    if (name !== undefined) return artifact === name;
    if (pattern === undefined) return true;
    // The pinned release depends on minimatch (its package.json), where a wildcard takes a name's leading dot only
    // when asked to; neither the README nor anything read here says how the action asks. Not restated, so refused,
    // and for every pattern: a wider refusal than the doubt needs.
    if (artifact.startsWith(".")) {
      throw new Error(
        `how a pattern reads the artifact name ${artifact}, which starts with a dot, is not read by this model`,
      );
    }
    return wildcardMatch(pattern, artifact);
  };
  const uploads = operations.filter((op) => op.workflow === download.workflow && op.kind === "upload");
  const namesOf = (jobs: (id: string) => boolean) =>
    uploads.filter((op) => jobs(op.job)).flatMap((op) => uploadedNames(op, byId.get(op.job)!));
  const flat = name !== undefined || merge === "true";
  return {
    directories: Object.fromEntries(
      namesOf((id) => before.has(id))
        .filter(selects)
        .map((n) => [n, flat ? path : `${path}/${n}`]),
    ),
    unordered: namesOf((id) => id !== download.job && !before.has(id) && !after.has(id)).filter(selects),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The checks

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
const shown = (v: unknown): string => (v === null || v === undefined ? "(none)" : JSON.stringify(v));
const keyOf = (op: ArtifactOperation): string => `${op.workflow} job ${op.job} step "${op.step}"`;
const sorted = (xs: string[]): string[] => [...xs].sort();
/** A runner path as a step script writes it. */
const inShell = (path: string): string => path.split(RUNNER_TEMP).join("$RUNNER_TEMP");
/** Whether a script line names `dir` itself or a path under it, as a word. */
const namesPath = (line: string, dir: string): boolean =>
  line.split(/[\s"'=;|&(){}<>]+/).some((word) => word === dir || word.startsWith(`${dir}/`));

function pinViolations(operations: Located[]): string[] {
  const out: string[] = [];
  for (const op of operations) {
    const pin = op.kind === "upload" ? UPLOAD_ARTIFACT : DOWNLOAD_ARTIFACT;
    if (op.uses !== pinned(pin)) {
      out.push(`PIN: ${keyOf(op)} uses ${op.uses}, expected ${pinned(pin)} (${pin.release})`);
    } else if (op.release !== pin.release) {
      out.push(`PIN: ${keyOf(op)} names the release ${shown(op.release)} beside its commit, expected "${pin.release}"`);
    }
  }
  return out;
}

function inventoryViolations(operations: ArtifactOperation[]): string[] {
  const out: string[] = [];
  const expected = new Map(ARTIFACT_OPERATIONS.map((op) => [keyOf(op), op]));
  const actual = new Map(operations.map((op) => [keyOf(op), op]));
  if (actual.size !== operations.length) {
    out.push("INVENTORY: two artifact steps share one workflow, job and step name");
  }
  for (const [key, want] of expected) {
    const got = actual.get(key);
    if (got === undefined) {
      out.push(`INVENTORY: missing artifact operation: ${key} (${want.kind} of ${want.inputs.name ?? "artifacts"})`);
      continue;
    }
    if (got.kind !== want.kind) out.push(`INVENTORY: ${key} is ${got.kind}, expected ${want.kind}`);
    if (got.condition !== want.condition) {
      out.push(`INVENTORY: ${key} has if: ${shown(got.condition)}, expected ${shown(want.condition)}`);
    }
    for (const input of sorted([...new Set([...Object.keys(want.inputs), ...Object.keys(got.inputs)])])) {
      if (got.inputs[input] !== want.inputs[input]) {
        out.push(
          `INVENTORY: ${key} input ${input} is ${shown(got.inputs[input])}, expected ${shown(want.inputs[input])}`,
        );
      }
    }
  }
  for (const key of actual.keys()) {
    if (!expected.has(key)) out.push(`INVENTORY: unexpected artifact operation: ${key}`);
  }
  if (out.length === 0 && !same([...actual.keys()], [...expected.keys()])) {
    out.push("INVENTORY: the artifact operations are not in the stated order");
  }
  return out;
}

function jobViolations(file: string, id: string, job: Job, want: JobShape): string[] {
  const out: string[] = [];
  const at = `${file} job ${id}`;
  for (const field of Object.keys(want) as (keyof JobShape)[]) {
    if (field === "steps" || field === "body" || same(job.shape[field], want[field])) continue;
    const category = field === "permissions" ? "AUTHORITY" : "JOBS";
    out.push(`${category}: ${at} has ${field} ${shown(job.shape[field])}, expected ${shown(want[field])}`);
  }
  // Everything else the job says outside its steps: a key the fields above do not read (continue-on-error turns a
  // failed comparison into a passing job, defaults moves every relative path a consumer reads, a container changes
  // where every step runs), or a value in a form they read as absent (an environment given as one expression).
  if (job.shape.body !== want.body) {
    out.push(
      `JOBS: ${at} says something else outside its steps (keys [${job.keys.join(", ")}]; fingerprint ${job.shape.body}, expected ${want.body})`,
    );
  }
  if (!job.matrixRead) out.push(`JOBS: ${at} has a matrix that is not a plain include: list, which is not read`);
  // `<fingerprint> <name>`: the fingerprint, a space, the name.
  const names = job.steps.map((s) => s.name);
  const wantNames = want.steps.map((entry) => entry.slice(FINGERPRINT + 1));
  if (!same(names, wantNames)) {
    out.push(`STEPS: ${at} runs the steps ${shown(names)}, expected ${shown(wantNames)}`);
  } else {
    job.steps.forEach((step, i) => {
      const stated = want.steps[i].slice(0, FINGERPRINT);
      if (step.fingerprint !== stated) {
        out.push(
          `STEPS: ${at} step "${step.name}" is not the stated one (fingerprint ${step.fingerprint}, expected ${stated}); it now says ${step.said}`,
        );
      }
    });
  }
  return out;
}

function structureViolations(workflows: Workflow[]): string[] {
  const out: string[] = [];
  for (const [file, want] of Object.entries(ARTIFACT_WORKFLOWS)) {
    const workflow = workflows.find((w) => w.file === file);
    if (workflow === undefined) {
      out.push(`AUTHORITY: ${file} is missing`);
      continue;
    }
    if (!same(workflow.triggers, want.triggers)) {
      out.push(`AUTHORITY: ${file} runs on [${workflow.triggers.join(", ")}], expected [${want.triggers.join(", ")}]`);
    }
    if (!same(workflow.permissions, want.permissions)) {
      out.push(
        `AUTHORITY: ${file} grants the token ${shown(workflow.permissions)}, expected ${shown(want.permissions)}`,
      );
    }
    if (workflow.head !== want.head) {
      out.push(
        `AUTHORITY: ${file} says something else outside its jobs (keys [${workflow.headKeys.join(", ")}]; fingerprint ${workflow.head}, expected ${want.head}): its name, a trigger's filter, the token, concurrency, or a key such as env or defaults`,
      );
    }
    const ids = workflow.jobs.map((j) => j.id);
    if (!same(ids, want.jobIds)) {
      out.push(`JOBS: ${file} has the jobs [${ids.join(", ")}], expected [${want.jobIds.join(", ")}]`);
    }
    const stated = ARTIFACT_JOBS[file] ?? {};
    for (const [id, shape] of Object.entries(stated)) {
      const job = workflow.jobs.find((j) => j.id === id);
      if (job === undefined) out.push(`JOBS: ${file} has no job ${id}`);
      else out.push(...jobViolations(file, id, job, shape));
    }
    for (const job of workflow.jobs) {
      if (stated[job.id] === undefined && !same(job.shape.permissions, want.otherTokens[job.id] ?? null)) {
        out.push(
          `AUTHORITY: ${file} job ${job.id} holds the token ${shown(job.shape.permissions)}, expected ${shown(want.otherTokens[job.id] ?? null)}`,
        );
      }
      // In every job of the workflow, listed or not: only the actions stated for it, each referenced as stated.
      for (const step of job.steps) {
        if (step.uses === null) continue;
        if (!want.actions.includes(actionName(step.uses))) {
          out.push(
            `AUTHORITY: ${file} job ${job.id} uses ${step.uses}, an action this contract does not list for the workflow`,
          );
        } else if (referenceProblem(step.uses) !== null) {
          out.push(`AUTHORITY: ${file} job ${job.id} uses ${step.uses}: ${referenceProblem(step.uses)}`);
        }
      }
    }
  }
  return out;
}

function authorityViolations(operations: ArtifactOperation[]): string[] {
  const out: string[] = [];
  for (const op of operations) {
    if (ARTIFACT_WORKFLOWS[op.workflow] === undefined) {
      out.push(`AUTHORITY: ${op.workflow} moves artifacts but its triggers and token are not stated`);
    }
    if (ARTIFACT_JOBS[op.workflow]?.[op.job] === undefined) {
      out.push(`JOBS: ${op.workflow} job ${op.job} moves artifacts but its shape is not stated`);
    }
    if (op.kind !== "download") continue;
    for (const input of ["github-token", "repository", "run-id"]) {
      if (op.inputs[input] !== undefined) {
        out.push(`AUTHORITY: ${keyOf(op)} sets ${input}: a download from another run or repository`);
      }
    }
  }
  return out;
}

const scriptLines = (job: Job): string[] => job.steps.flatMap((s) => (s.run ?? "").split("\n")).map((l) => l.trim());

function canonicalBuildViolations(files: WorkflowFiles, workflow: Workflow, operations: ArtifactOperation[]): string[] {
  const out: string[] = [];
  const file = workflow.file;
  const ops = operations.filter((op) => op.workflow === file);
  const job = (id: string) => workflow.jobs.find((j) => j.id === id);
  const build = job("build");
  const recompute = job("vkey-recompute");
  const compare = job("compare");
  if (build === undefined || recompute === undefined || compare === undefined) {
    return [`LAYOUT: ${file} lacks a job the artifacts move through (build, vkey-recompute, compare)`];
  }
  const runners = build.shape.matrix.map((cell) => cell.runner ?? "");
  const operation = (jobId: string, kind: "upload" | "download") =>
    ops.find((op) => op.job === jobId && op.kind === kind);
  const buildUpload = operation("build", "upload");
  const recomputeDownload = operation("vkey-recompute", "download");
  const recomputeUpload = operation("vkey-recompute", "upload");
  const compareDownload = operation("compare", "download");
  const evidenceUpload = operation("compare", "upload");
  if (!buildUpload || !recomputeDownload || !recomputeUpload || !compareDownload || !evidenceUpload) {
    return [`LAYOUT: ${file} lacks an upload or a download the canonical build moves its records through`];
  }
  const derive = (download: ArtifactOperation): Extraction | null => {
    try {
      const derived = extraction(files, download, ops);
      for (const artifact of derived.unordered) {
        out.push(
          `LAYOUT: ${keyOf(download)} may also take ${artifact}, uploaded by a job that runs neither before nor after it`,
        );
      }
      return derived;
    } catch (error) {
      out.push(
        `LAYOUT: where ${keyOf(download)} extracts cannot be derived: ${error instanceof Error ? error.message : String(error)}`,
      );
      return null;
    }
  };

  // build: the driver writes the directory that is uploaded, under the host label the comparison names.
  const driver = `bash scripts/sp1-canonical/canonical-build.sh "${inShell(buildUpload.inputs.path ?? "")}" "github-\${{ matrix.runner }}"`;
  if (!scriptLines(build).includes(driver)) {
    out.push(
      `SOURCE: ${file} job build uploads ${buildUpload.inputs.path}, which the canonical build driver does not write`,
    );
  }

  // vkey-recompute: reads every downloaded build, in the stated lines, and writes the records it uploads.
  const recomputeStep = recompute.steps.find((s) => (s.run ?? "").includes("prove vkey --elf"));
  const recomputeScript = (recomputeStep?.run ?? "").split("\n").map((l) => l.trim());
  const loop = recomputeScript.map((l) => /^for runner in (.+); do$/.exec(l)).find((m) => m !== null);
  const looped = loop ? loop[1].split(/\s+/) : [];
  const buildLine = recomputeScript.map((l) => /^build="(.+)"$/.exec(l)).find((m) => m !== null);
  const recordLine = recomputeScript.map((l) => /^record="(.+)"$/.exec(l)).find((m) => m !== null);
  const read = looped.map((r) => (buildLine ? buildLine[1] : "").split("$runner").join(r));
  const extracted = derive(recomputeDownload);
  if (extracted !== null) {
    for (const dir of read) {
      if (!Object.values(extracted.directories).includes(dir)) {
        out.push(`LAYOUT: ${file} job vkey-recompute reads ${dir}, which no downloaded artifact is extracted to`);
      }
    }
    for (const [artifact, dir] of Object.entries(extracted.directories)) {
      if (!read.includes(dir)) {
        out.push(`LAYOUT: ${file} job vkey-recompute downloads ${artifact} to ${dir}, which the recompute never reads`);
      }
    }
  }
  if (!same(sorted(looped), sorted(runners))) {
    out.push(
      `LAYOUT: ${file} job vkey-recompute recomputes for [${looped.join(", ")}], the matrix builds on [${runners.join(", ")}]`,
    );
  }
  const downloadDir = recomputeDownload.inputs.path ?? ".";
  const touching = scriptLines(recompute).filter(
    (l) => /\$\{?(build|elf)\b/.test(l) || namesPath(l, downloadDir) || l.includes(`${downloadDir}/`),
  );
  if (!same(touching, RECOMPUTE_READS)) {
    out.push(
      `LAYOUT: ${file} job vkey-recompute names the downloaded builds in lines this contract does not state: ${shown(touching.filter((l) => !RECOMPUTE_READS.includes(l)))}; missing: ${shown(RECOMPUTE_READS.filter((l) => !touching.includes(l)))}`,
    );
  }
  const recordsDir = recomputeUpload.inputs.path ?? "";
  if (!recordLine || !recordLine[1].startsWith(`${recordsDir}/`)) {
    out.push(`SOURCE: ${file} job vkey-recompute uploads ${recordsDir}, where the recompute writes no record`);
  }
  const writing = scriptLines(recompute).filter((l) => /\$\{?record\b/.test(l) || namesPath(l, recordsDir));
  if (!same(writing, RECOMPUTE_WRITES)) {
    out.push(
      `SOURCE: ${file} job vkey-recompute names its uploaded records in lines this contract does not state: ${shown(writing.filter((l) => !RECOMPUTE_WRITES.includes(l)))}; missing: ${shown(RECOMPUTE_WRITES.filter((l) => !writing.includes(l)))}`,
    );
  }
  if (recomputeStep === undefined) {
    out.push(`COMPARISON: ${file} job vkey-recompute has no step that recomputes a vkey from an ELF`);
  } else if (recomputeStep.condition !== null) {
    out.push(
      `COMPARISON: ${file} job vkey-recompute step "${recomputeStep.name}" has if: ${shown(recomputeStep.condition)}; it must always run`,
    );
  }

  // compare: every build and every recompute record reaches the comparison, from where they were extracted.
  const compareStep = compare.steps.find((s) => (s.run ?? "").includes("scripts/check-sp1-held-subject-build.ts"));
  if (compareStep === undefined) {
    out.push(`COMPARISON: ${file} job compare has no step that runs scripts/check-sp1-held-subject-build.ts`);
    return out;
  }
  if (compareStep.condition !== null) {
    out.push(
      `COMPARISON: ${file} job compare step "${compareStep.name}" has if: ${shown(compareStep.condition)}; it must always run`,
    );
  }
  const script = compareStep.run ?? "";
  const builds = [...script.matchAll(/--build (\S+?)=(\S+)/g)].map((m) => ({ host: m[1], dir: m[2] }));
  const recomputes = [...script.matchAll(/--recompute (\S+)/g)].map((m) => m[1]);
  const placed = derive(compareDownload)?.directories ?? {};
  const recordName = (recordLine ? recordLine[1] : "").slice(recordsDir.length + 1);
  const wantBuilds = runners.map((r) => ({
    host: `github-${r}`,
    dir: placed[`canonical-build-${r}`] ?? "(not extracted)",
  }));
  const wantRecomputes = runners.map(
    (r) => `${placed[recomputeUpload.inputs.name ?? ""] ?? "(not extracted)"}/${recordName.split("$runner").join(r)}`,
  );
  if (!same(builds, wantBuilds)) {
    out.push(
      `LAYOUT: ${file} job compare is given the builds ${shown(builds)}, the downloads extract ${shown(wantBuilds)}`,
    );
  }
  if (!same(recomputes, wantRecomputes)) {
    out.push(
      `LAYOUT: ${file} job compare is given the recomputes ${shown(recomputes)}, the downloads extract ${shown(wantRecomputes)}`,
    );
  }
  const consumed = new Set([...builds.map((b) => b.dir), ...recomputes.map((r) => r.slice(0, r.lastIndexOf("/")))]);
  for (const [artifact, dir] of Object.entries(placed)) {
    if (!consumed.has(dir)) {
      out.push(`LAYOUT: ${file} job compare downloads ${artifact} to ${dir}, which the comparison never reads`);
    }
  }
  const root = compareDownload.inputs.path ?? ".";
  const unstated = scriptLines(compare).filter(
    (l) => (namesPath(l, root) || l.includes(`${root}/`)) && !/^--(build|recompute) \S+ \\$/.test(l),
  );
  if (unstated.length > 0) {
    out.push(
      `LAYOUT: ${file} job compare names the downloaded artifacts outside the comparison's arguments: ${shown(unstated)}`,
    );
  }
  const minHosts = /--min-hosts (\d+)/.exec(script)?.[1];
  if (minHosts !== String(runners.length)) {
    out.push(
      `COMPARISON: ${file} job compare requires ${shown(minHosts)} hosts, the matrix builds on ${runners.length}`,
    );
  }
  const records = /--records "([^"]+)"/.exec(script)?.[1] ?? "";
  const wantEvidence = [`${records}.raw.json`, records].join("\n");
  if (inShell(evidenceUpload.inputs.path ?? "") !== wantEvidence) {
    out.push(
      `SOURCE: ${file} job compare uploads ${shown(evidenceUpload.inputs.path)}, the comparison writes its observation and records to ${shown(wantEvidence)}`,
    );
  }
  // The whole command, derived: an argument beyond these (one that relaxes the comparison, say) is a difference.
  const wantCommand = [
    "set -euo pipefail",
    "npx tsx scripts/check-sp1-held-subject-build.ts \\",
    ...wantBuilds.map((b) => `--build ${b.host}=${b.dir} \\`),
    ...wantRecomputes.map((r) => `--recompute ${r} \\`),
    `--min-hosts ${runners.length} \\`,
    `--records "${records}"`,
  ];
  const command = script
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  if (!same(command, wantCommand)) {
    out.push(`COMPARISON: ${file} job compare runs ${shown(command)}, expected exactly ${shown(wantCommand)}`);
  }
  return out;
}

/**
 * Each upload outside the canonical build is of the paths its own job writes or checks: for every uploaded path, the
 * argument of the job's own step that names it.
 */
const WRITTEN_BY: [workflow: string, job: string, artifact: string, by: (paths: string[]) => string[]][] = [
  [
    "rustsec-audit.yml",
    "drift",
    "rustsec-live-observation",
    ([p]) => [`--out "${inShell(p)}"`, `--live "${inShell(p)}"`],
  ],
  ["vnext-kernel-assurance.yml", "slither", "vnext-kernel-slither-raw", ([p]) => [`--raw-scan ${p}`]],
  ["vnext-kernel-assurance.yml", "slither", "vnext-kernel-slither-sarif-raw", ([p]) => [`--raw-sarif ${p}`]],
  [
    "vnext-kernel-assurance.yml",
    "slither",
    "vnext-kernel-slither-sarif-projection",
    ([report, sarif]) => [`--report ${report}`, `--out ${sarif}`],
  ],
  ["vnext-kernel-assurance.yml", "authority-completeness", "vnext-kernel-authority-census", ([p]) => [`--out ${p}`]],
  [
    "vnext-kernel-assurance.yml",
    "stateful-authority",
    "vnext-kernel-stateful-authority-evidence",
    ([p]) => [`git diff --exit-code -- ${p}`],
  ],
];

function sourceViolations(workflows: Workflow[], operations: ArtifactOperation[]): string[] {
  const out: string[] = [];
  for (const [file, jobId, artifact, by] of WRITTEN_BY) {
    const job = workflows.find((w) => w.file === file)?.jobs.find((j) => j.id === jobId);
    const upload = operations.find((op) => op.workflow === file && op.job === jobId && op.inputs.name === artifact);
    if (job === undefined || upload === undefined) continue; // reported by the inventory
    const lines = scriptLines(job);
    for (const needle of by((upload.inputs.path ?? "").split("\n"))) {
      // The argument, ended by the line's end, a space or a continuation: a longer path is another file.
      if (!lines.some((l) => `${l} `.includes(`${needle} `))) {
        out.push(`SOURCE: ${file} job ${jobId} uploads ${artifact}, but no step of the job has ${needle}`);
      }
    }
  }
  return out;
}

/**
 * In every workflow file, the forms of reaching the artifact store outside the two actions that this file knows:
 * a script line that calls the store's API, the gh client for it, or the runner's own artifact service; and a job
 * that hands its steps to a reusable workflow, a local action or a container action, whose artifact operations would
 * not be in the inventory. A known-forms check: in a workflow outside the three, an action of another kind that
 * reaches the store is not seen (in the three, the actions a workflow may use are stated).
 */
function sideChannelViolations(workflows: Workflow[]): string[] {
  const out: string[] = [];
  const reaches =
    /gh run download|gh api [^|;&]*artifact|\/actions\/(?:runs\/[^\s"']+\/)?artifacts|ACTIONS_RUNTIME_TOKEN|ACTIONS_RUNTIME_URL|ACTIONS_RESULTS_URL/i;
  for (const workflow of workflows) {
    for (const job of workflow.jobs) {
      if (job.calls !== null) {
        out.push(
          `AUTHORITY: ${workflow.file} job ${job.id} calls the workflow ${job.calls}, whose steps are not read here`,
        );
      }
      for (const step of job.steps) {
        if (step.uses !== null && /^(\.{1,2}\/|docker:)/.test(step.uses)) {
          out.push(`AUTHORITY: ${workflow.file} job ${job.id} uses ${step.uses}, whose steps are not read here`);
        }
      }
      for (const line of scriptLines(job)) {
        if (reaches.test(line)) {
          out.push(
            `AUTHORITY: ${workflow.file} job ${job.id} reaches the artifact store outside the two actions: ${line}`,
          );
        }
      }
    }
  }
  return out;
}

/** Everything in which the workflows differ from the contract; empty when they hold it. */
export function artifactContractViolations(files: WorkflowFiles): string[] {
  const { operations, unread } = artifactOperations(files);
  if (unread.length > 0) return unread.map((u) => `UNREAD: ${u}`);
  const workflows = Object.entries(files).map(([file, source]) => parseWorkflow(file, source));
  const out = [
    ...pinViolations(operations),
    ...inventoryViolations(operations),
    ...structureViolations(workflows),
    ...authorityViolations(operations),
    ...sourceViolations(workflows, operations),
    ...sideChannelViolations(workflows),
  ];
  const canonicalBuild = workflows.find((w) => w.file === "sp1-canonical-build.yml");
  if (canonicalBuild === undefined) out.push("LAYOUT: sp1-canonical-build.yml is missing");
  else out.push(...canonicalBuildViolations(files, canonicalBuild, operations));
  return out;
}
